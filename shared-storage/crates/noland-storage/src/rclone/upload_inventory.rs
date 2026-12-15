// SPDX-License-Identifier: GPL-3.0-only
//! Upload adaptation of No Land cc405b1b's pack_reader private Unix session.
//! Only inventory calls use the shared backend. Exact-key cat, supervised
//! transfers, publication and deletion retain their original command paths.
use super::*;

fn invalid() -> RcloneFailure {
    RcloneFailure {
        class: RemoteErrorClass::Permanent,
        message: "invalid private inventory response".into(),
    }
}

fn unavailable() -> RcloneFailure {
    RcloneFailure {
        class: RemoteErrorClass::Retryable,
        message: "private inventory process unavailable".into(),
    }
}

impl RcloneStorage {
    pub(super) fn enable_inventory_pool(&self, config: &Path) {
        if let Ok(mut pool) = self.upload_reader.lock() {
            *pool = pack_reader::PackReader::for_upload(config, self.credential_handoff.clone())
                .map(Arc::new);
        }
    }

    pub(super) fn close_inventory_pool(&self) {
        if let Ok(mut pool) = self.upload_reader.lock() {
            pool.take();
        }
    }

    pub(super) async fn pooled_inventory(
        &self,
        mode: ControlOutput<'_>,
    ) -> Option<std::result::Result<String, RcloneFailure>> {
        let (method, key) = match mode {
            ControlOutput::Stat(key) => ("stat", key),
            ControlOutput::List(key) => ("list", key),
            _ => return None,
        };
        let pool = self.upload_reader.lock().ok()?.clone()?;
        let Some(server) = pool
            .inventory_server(&self.extra_args, &self.metrics.rclone_invocations)
            .await
        else {
            self.close_inventory_pool();
            return Some(Err(unavailable()));
        };
        let (socket, password) = server.inventory_socket()?;
        let body = serde_json::json!({
            "fs": self.root_remote(), "remote": key.as_str(),
            "opt": {"recurse": method == "list", "noModTime": true, "noMimeType": true}
        });
        let response = tokio::time::timeout(
            self.control_timeout,
            request(socket, password, method, &body),
        )
        .await;
        let result = match response {
            Ok(Ok(bytes)) => decode(&bytes, mode),
            _ => Err(unavailable()),
        };
        // The existing retry gate owns retries. Never interpret a failed
        // socket, dead backend, or truncated response as an empty repository.
        if result.as_ref().is_err_and(|e| e.class.is_retryable()) {
            self.close_inventory_pool();
        }
        Some(result)
    }
}

async fn request(
    socket: &Path,
    password: uuid::Uuid,
    method: &str,
    body: &serde_json::Value,
) -> std::io::Result<Vec<u8>> {
    // The session directory can exceed macOS's sockaddr_un limit. As with
    // pack reads, resolve only the socket basename from the private cwd.
    let mut command = Command::new("/usr/bin/curl");
    command
        .env_clear()
        .current_dir(socket.parent().unwrap())
        .args([
            "--disable",
            "--silent",
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=http",
            "--connect-timeout",
            "5",
            "--unix-socket",
        ])
        .arg(socket.file_name().unwrap())
        .args([
            "--header",
            "Content-Type: application/json",
            "--write-out",
            "%{http_code}",
            "--config",
            "-",
        ])
        .arg(format!("http://localhost/operations/{method}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = ReapedChild(command.spawn()?, None);
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    // Both credentials and request data travel over a pipe, never argv.
    let data = format!(
        "user = \"quicksave:{}\"\ndata-binary = {}\n",
        password.simple(),
        serde_json::Value::String(body.to_string())
    );
    let ((), bytes, status) = tokio::try_join!(
        async move { stdin.write_all(data.as_bytes()).await },
        read_capped_output(stdout, 64 * 1024 * 1024, "inventory exceeds limit"),
        child.wait(),
    )?;
    if !status.success() {
        return Err(std::io::Error::other("private inventory transport failed"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn malformed_inventory_cannot_authorize_absence_or_escape_prefix() {
        let key = RemoteKey::new("maintenance/activity");
        for bytes in [
            r#"{"list":[{"Path":"outside/claim","Size":1,"IsDir":false}]}200"#,
            r#"{"error":"permission denied","status":404,"path":"operations/list"}404"#,
            r#"{"list":null}200"#,
        ] {
            assert!(decode(bytes.as_bytes(), ControlOutput::List(&key)).is_err());
        }
        assert!(matches!(
            decode(b"{}200", ControlOutput::Stat(&key)),
            Err(RcloneFailure {
                class: RemoteErrorClass::Permanent,
                ..
            })
        ));
    }

    #[tokio::test]
    #[ignore = "real rclone with private local fixture"]
    async fn real_upload_inventory_reuses_one_backend_and_closes_before_publication() {
        let dir = StagingTree::new("upload-inventory").unwrap();
        std::fs::set_permissions(&dir.root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = dir.root.join("local.conf");
        std::fs::write(&config, "[fixture]\ntype = local\n").unwrap();
        let cloud = dir.root.join("cloud");
        std::fs::create_dir(&cloud).unwrap();
        let mut storage = RcloneStorage::new("fixture", cloud.to_string_lossy());
        storage.extra_args = vec!["--config".into(), config.to_string_lossy().into()];
        storage.control_timeout = std::time::Duration::from_secs(5);
        storage.enable_inventory_pool(&config);
        let prefix = RemoteKey::new("maintenance/activity");
        let key = prefix.join("claim.enc");
        assert!(storage.list_prefix(&prefix).await.unwrap().is_empty());
        assert!(storage.stat(&key).await.unwrap().is_none());
        std::fs::create_dir_all(cloud.join(prefix.as_str())).unwrap();
        std::fs::write(cloud.join(key.as_str()), b"abc").unwrap();
        assert_eq!(storage.stat(&key).await.unwrap().unwrap().size, 3);
        assert_eq!(storage.list_prefix(&prefix).await.unwrap()[0].key, key);
        std::fs::remove_file(cloud.join(key.as_str())).unwrap();
        assert!(storage.stat(&key).await.unwrap().is_none());
        assert_eq!(storage.operation_metrics().rclone_invocations, 1);
        storage
            .put_small_versioned(
                Bytes::from_static(b"revision"),
                &RemoteKey::new("catalog/LATEST"),
            )
            .await
            .unwrap();
        assert!(storage.upload_reader.lock().unwrap().is_none());
        assert!(!std::fs::read_dir(&dir.root).unwrap().any(|e| e
            .unwrap()
            .path()
            .extension()
            .is_some_and(|s| s == "sock")));
        assert_eq!(storage.operation_metrics().rclone_invocations, 2);
    }
}

fn decode(bytes: &[u8], mode: ControlOutput<'_>) -> std::result::Result<String, RcloneFailure> {
    let (json, status) = bytes
        .split_at_checked(bytes.len().checked_sub(3).ok_or_else(invalid)?)
        .ok_or_else(invalid)?;
    if status != b"200" {
        let error: serde_json::Value = serde_json::from_slice(json).map_err(|_| invalid())?;
        let message = error["error"].as_str().ok_or_else(invalid)?;
        if status == b"404"
            && error["status"] == 404
            && error["path"] == "operations/list"
            && matches!(mode, ControlOutput::List(_))
            && message == "error in ListJSON: directory not found"
        {
            return Ok("[]".into());
        }
        let class = classify_remote_error(None, message);
        return Err(RcloneFailure {
            class: if class == RemoteErrorClass::NotFound {
                RemoteErrorClass::Permanent
            } else {
                class
            },
            message: "private inventory request failed".into(),
        });
    }
    match mode {
        ControlOutput::Stat(key) => {
            // Require an explicit null; a missing field is a protocol error.
            let mut response: serde_json::Value =
                serde_json::from_slice(json).map_err(|_| invalid())?;
            let item = response.get_mut("item").ok_or_else(invalid)?.take();
            if item.is_null() {
                return Err(RcloneFailure {
                    class: RemoteErrorClass::NotFound,
                    message: "object absent".into(),
                });
            }
            let object: ListedObject = serde_json::from_value(item).map_err(|_| invalid())?;
            if object.path != key.as_str() {
                return Err(invalid());
            }
            serde_json::to_string(&object).map_err(|_| invalid())
        }
        ControlOutput::List(prefix) => {
            #[derive(serde::Deserialize)]
            struct Inventory {
                list: Vec<ListedObject>,
            }
            let mut response: Inventory = serde_json::from_slice(json).map_err(|_| invalid())?;
            let base = format!("{}/", prefix.as_str());
            for object in &mut response.list {
                object.path = object
                    .path
                    .strip_prefix(&base)
                    .ok_or_else(invalid)?
                    .to_owned();
            }
            // Feed the original listing validator relative keys, as lsjson does.
            serde_json::to_string(&response.list).map_err(|_| invalid())
        }
        _ => Err(invalid()),
    }
}
