// SPDX-License-Identifier: GPL-3.0-only
//! Private native OAuth integration. No returned token is an IPC DTO.

#[cfg(feature = "native-oauth")]
use crate::boundary as dto;
use crate::interfaces::{NativeFuture, ServiceOAuth};
#[cfg(any(not(feature = "native-oauth"), not(windows)))]
use anyhow::bail;
use anyhow::Result;
#[cfg(any(feature = "native-oauth", target_os = "macos", target_os = "linux"))]
use anyhow::{anyhow, ensure};
#[cfg(feature = "native-oauth")]
use serde_json::json;
use serde_json::Value;
#[cfg(feature = "native-oauth")]
use std::{future::Future, sync::Arc};

pub(super) struct NativeOAuth;
impl ServiceOAuth for NativeOAuth {
    fn supports(&self, kind: &str) -> bool {
        cfg!(feature = "native-oauth")
            && matches!(
                kind,
                "google_drive" | "microsoft_onedrive" | "microsoft_one_drive" | "dropbox" | "box"
            )
    }

    fn authorize<'a>(&'a self, input: Value) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            #[cfg(feature = "native-oauth")]
            {
                self.authorize_native(input).await
            }
            #[cfg(not(feature = "native-oauth"))]
            {
                let _ = input;
                bail!("This build does not include the native OAuth bridge");
            }
        })
    }
}

#[cfg(feature = "native-oauth")]
impl NativeOAuth {
    async fn authorize_native(&self, mut input: Value) -> Result<Value> {
        let kind = match dto::id(&input, "kind")? {
            "microsoft_one_drive" => "microsoft_onedrive",
            other => other,
        }
        .to_owned();
        input["kind"] = json!(kind);
        ensure!(
            self.supports(&kind),
            "This provider has no supported native OAuth flow"
        );
        let mut fields = input.get("fields").cloned().unwrap_or_else(|| json!({}));
        ensure!(fields.is_object(), "Provider fields must be an object");
        let is_onedrive = kind == "microsoft_onedrive";
        if is_onedrive {
            ensure!(
                fields.get("drive_id").is_none() && fields.get("drive_type").is_none(),
                "OneDrive drive IDs and types must be discovered by QuickSave, not supplied manually."
            );
        }
        let client_id = input
            .get("clientId")
            .or_else(|| fields.get("client_id"))
            .and_then(Value::as_str)
            .filter(|value| {
                !value.trim().is_empty()
                    && value.len() <= 4096
                    && !value.chars().any(char::is_control)
            })
            .ok_or_else(|| anyhow!("Use your registered native/public OAuth client ID"))?
            .to_owned();
        if let Some(existing) = fields.get("client_id").and_then(Value::as_str) {
            ensure!(
                existing == client_id,
                "Conflicting OAuth client IDs are not allowed"
            );
        }
        let client_secret = input
            .get("clientSecret")
            .or_else(|| fields.get("client_secret"))
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .as_str()
                    .filter(|value| {
                        value.len() <= 64 * 1024 && !value.chars().any(char::is_control)
                    })
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow!("Invalid native OAuth client secret"))
            })
            .transpose()?;
        if let (Some(existing), Some(secret)) = (
            fields.get("client_secret").and_then(Value::as_str),
            client_secret.as_deref(),
        ) {
            ensure!(
                existing == secret,
                "Conflicting OAuth client secrets are not allowed"
            );
        }
        fields["client_id"] = json!(client_id);
        if let Some(secret) = &client_secret {
            fields["client_secret"] = json!(secret);
        }
        let request = quicksave_oauth::OAuthRequest {
            kind,
            client_id,
            client_secret,
        };
        let authorization = if request.kind == "box" {
            quicksave_oauth::authorize_box_confidential(request, Arc::new(open_oauth_browser)).await
        } else {
            quicksave_oauth::authorize(request, Arc::new(open_oauth_browser)).await
        };
        let mut tokens = authorization.map_err(|error| {
            if error.is::<quicksave_oauth::BrowserHandoffFailed>() {
                anyhow!(dto::OAUTH_BROWSER_UNAVAILABLE)
            } else {
                anyhow!("Native OAuth did not complete. No provider was connected.")
            }
        })?;
        ensure!(
            !tokens.access_token.is_empty() && tokens.expires_at > 0,
            "The provider did not issue a usable OAuth token"
        );
        if is_onedrive {
            attach_onedrive_fields(
                &mut fields,
                &tokens,
                quicksave_oauth::discover_onedrive_drive,
            )
            .await?;
        }
        let credentials = json!({
            "type":"o_auth2",
            "value":{
                "access_token":std::mem::take(&mut tokens.access_token),
                "refresh_token":tokens.refresh_token.take(),
                "expires_at":tokens.expires_at,
            },
        });
        let object = input
            .as_object_mut()
            .ok_or_else(|| anyhow!("Invalid native connection input"))?;
        object.remove("clientId");
        object.remove("clientSecret");
        object.insert("fields".into(), fields);
        object.insert("credentials".into(), credentials);
        // The caller moves this directly into the native vault-backed store,
        // then runs actual provider health verification before connected.
        Ok(input)
    }
}

#[cfg(feature = "native-oauth")]
async fn attach_onedrive_fields<'a, F>(
    fields: &mut Value,
    tokens: &'a quicksave_oauth::OAuthTokens,
    discover: impl FnOnce(&'a str) -> F,
) -> Result<()>
where
    F: Future<Output = Result<(String, String)>>,
{
    ensure!(
        tokens
            .refresh_token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty()),
        dto::OAUTH_REFRESH_TOKEN_REQUIRED
    );
    let (drive_id, drive_type) = discover(&tokens.access_token).await?;
    fields["drive_id"] = Value::String(drive_id);
    fields["drive_type"] = Value::String(drive_type);
    Ok(())
}

fn allowed_browser_url(url: &str) -> Result<()> {
    #[cfg(feature = "native-oauth")]
    return quicksave_oauth::validate_authorization_browser_url(url);
    #[cfg(not(feature = "native-oauth"))]
    {
        let _ = url;
        bail!("This build does not include native OAuth browser authorization")
    }
}

#[cfg(target_os = "linux")]
const LINUX_BROWSER_OPENER: &str = "/usr/bin/gio";

#[cfg(target_os = "linux")]
fn linux_browser_command(
    url: &str,
    get_env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<std::process::Command> {
    let mut command = std::process::Command::new(LINUX_BROWSER_OPENER);
    command
        .args(["open", url])
        .env_clear()
        .env("LANG", "C.UTF-8")
        .env("PATH", "/usr/bin:/bin");
    // GIO needs the session's MIME associations, display, and desktop bus.
    // Do not inherit browser overrides, loader options, or credentials.
    for name in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_CONFIG_DIRS",
        "XDG_DATA_HOME",
        "XDG_DATA_DIRS",
        "XDG_CURRENT_DESKTOP",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        let Some(value) = get_env(name).filter(|value| !value.is_empty()) else {
            continue;
        };
        ensure!(
            value.len() <= 8192,
            "Native desktop session metadata is oversized"
        );
        if name == "DBUS_SESSION_BUS_ADDRESS" {
            ensure!(
                value.to_str().is_some_and(|address| {
                    (address.starts_with("unix:path=") || address.starts_with("unix:abstract="))
                        && !address.contains(';')
                        && !address.chars().any(char::is_control)
                }),
                "OAuth browser handoff requires a local desktop session bus"
            );
        }
        command.env(name, value);
    }
    Ok(command)
}

/// Only called with a generated allowlisted authorization URL, after native
/// approval. Windows delegates to the safe native platform boundary, which
/// independently revalidates origins. Unix retains its fixed OS-owned opener.
/// No command interpreter or URL/error logging; bounded caller launch wait.
pub fn open_oauth_browser(url: &str) -> Result<()> {
    allowed_browser_url(url)?;
    #[cfg(windows)]
    return quicksave_platform::open_oauth_browser(url);
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use quicksave_platform::SafeRoot;
        use std::{
            os::unix::fs::MetadataExt,
            path::Path,
            process::Stdio,
            time::{Duration, Instant},
        };
        #[cfg(target_os = "macos")]
        let executable = "/usr/bin/open";
        #[cfg(target_os = "linux")]
        let executable = LINUX_BROWSER_OPENER;
        let executable_path = Path::new(executable);
        let parent = SafeRoot::open(
            executable_path
                .parent()
                .ok_or_else(|| anyhow!("Native browser opener path is invalid"))?,
        )?;
        let leaf = executable_path
            .file_name()
            .and_then(|leaf| leaf.to_str())
            .ok_or_else(|| anyhow!("Native browser opener path is invalid"))?;
        let (held, stamp) = parent
            .read_file(leaf)
            .map_err(|_| anyhow!("The trusted OS browser opener is unavailable"))?;
        let metadata = held
            .metadata()
            .map_err(|_| anyhow!("The trusted OS browser opener is unavailable"))?;
        ensure!(
            metadata.uid() == 0 && metadata.mode() & 0o022 == 0 && metadata.mode() & 0o111 != 0,
            "The OS browser opener is not trusted"
        );
        parent
            .verify_file(leaf, &stamp)
            .map_err(|_| anyhow!("The OS browser opener identity changed"))?;
        #[cfg(target_os = "macos")]
        let mut command = {
            let mut command = std::process::Command::new(executable);
            command.arg(url).env_clear().env("LANG", "C");
            command
        };
        #[cfg(target_os = "linux")]
        let mut command = linux_browser_command(url, |name| std::env::var_os(name))?;
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| anyhow!("The OS could not open the authorization browser"))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    ensure!(
                        status.success(),
                        "The OS could not open the authorization browser"
                    );
                    parent
                        .verify_file(leaf, &stamp)
                        .map_err(|_| anyhow!("The OS browser opener identity changed"))?;
                    return Ok(());
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!(
                        "The OS browser opener did not finish within its bounded launch deadline"
                    );
                }
            }
        }
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        bail!("A trusted native OAuth browser opener is not supported on this platform")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_browser_command_retains_only_approved_desktop_environment() {
        use std::{collections::BTreeMap, ffi::OsStr};
        let endpoint = "https://accounts.google.com/o/oauth2/v2/auth?client_id=synthetic";
        let synthetic = BTreeMap::from([
            ("HOME", "/fixture/home"),
            ("DISPLAY", ":99"),
            ("WAYLAND_DISPLAY", "wayland-fixture"),
            ("XDG_RUNTIME_DIR", "/fixture/session"),
            ("XDG_DATA_DIRS", "/usr/share:/var/lib/snapd/desktop"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/fixture/session/bus"),
            ("PATH", "/untrusted/fixture"),
            ("BROWSER", "/untrusted/fixture/browser"),
            ("LD_PRELOAD", "/untrusted/fixture/library.so"),
            ("RCLONE_CONFIG", "/private/fixture/config"),
        ]);
        let command =
            linux_browser_command(endpoint, |key| synthetic.get(key).copied().map(Into::into))
                .unwrap();
        assert_eq!(command.get_program(), OsStr::new(LINUX_BROWSER_OPENER));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [OsStr::new("open"), OsStr::new(endpoint)]
        );
        let actual: BTreeMap<_, _> = command
            .get_envs()
            .map(|(key, value)| (key.to_str().unwrap(), value.unwrap().to_str().unwrap()))
            .collect();
        assert_eq!(
            actual,
            BTreeMap::from([
                ("HOME", "/fixture/home"),
                ("DISPLAY", ":99"),
                ("WAYLAND_DISPLAY", "wayland-fixture"),
                ("XDG_RUNTIME_DIR", "/fixture/session"),
                ("XDG_DATA_DIRS", "/usr/share:/var/lib/snapd/desktop"),
                ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/fixture/session/bus"),
                ("LANG", "C.UTF-8"),
                ("PATH", "/usr/bin:/bin"),
            ])
        );
        for bad_bus in [
            "tcp:host=example.invalid",
            "unix:path=/fixture/bus;autolaunch:",
        ] {
            assert!(
                linux_browser_command(endpoint, |key| (key == "DBUS_SESSION_BUS_ADDRESS")
                    .then(|| bad_bus.into()))
                .is_err()
            );
        }
    }

    #[test]
    #[cfg(feature = "native-oauth")]
    fn browser_origin_validation_never_launches_a_browser() {
        assert!(allowed_browser_url(
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=synthetic"
        )
        .is_ok());
        assert!(allowed_browser_url("https://accounts.google.com.attacker.invalid/oauth").is_err());
        assert!(allowed_browser_url("file:///synthetic/unsafe").is_err());
        assert!(allowed_browser_url("https://www.dropbox.com/oauth2/authorize\nsecret").is_err());
        assert!(allowed_browser_url(
            "https://account.box.com/api/oauth2/authorize?client_id=synthetic"
        )
        .is_ok());
        assert!(allowed_browser_url("https://account.box.com.attacker.invalid/").is_err());
        for url in [
            "https://account.box.com@attacker.invalid/",
            "https://attacker.invalid@account.box.com/",
            "https://account.box.com:444/",
            "https://account.box.com\\@attacker.invalid/",
            "https://account.box.com/#fragment",
            "https://%61ccount.box.com/",
            "https://account.box.com/ bad",
        ] {
            assert!(allowed_browser_url(url).is_err());
        }
    }

    #[cfg(feature = "native-oauth")]
    #[tokio::test]
    async fn onedrive_rejects_manual_drive_fields_before_authorization() {
        for (kind, field) in [
            ("microsoft_onedrive", "drive_id"),
            ("microsoft_one_drive", "drive_type"),
        ] {
            // No client ID is needed to exercise validation before any browser handoff.
            let mut input = json!({"kind":kind,"fields":{}});
            input["fields"][field] = json!("renderer-controlled");
            let error = NativeOAuth.authorize(input).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                "OneDrive drive IDs and types must be discovered by QuickSave, not supplied manually."
            );
        }
    }

    #[cfg(feature = "native-oauth")]
    #[tokio::test]
    async fn onedrive_fields_contain_only_the_discovered_identity_and_existing_metadata() {
        let tokens = quicksave_oauth::OAuthTokens {
            access_token: "synthetic-fresh-bearer".into(),
            refresh_token: Some("synthetic-refresh".into()),
            expires_at: 1_900_000_000,
        };
        let mut fields = json!({"client_id":"synthetic-client","folder":"Backups"});
        attach_onedrive_fields(&mut fields, &tokens, |bearer| async move {
            assert_eq!(bearer, "synthetic-fresh-bearer");
            Ok(("discovered-drive".into(), "business".into()))
        })
        .await
        .unwrap();
        assert_eq!(
            fields,
            json!({"client_id":"synthetic-client","folder":"Backups",
                   "drive_id":"discovered-drive","drive_type":"business"})
        );
    }

    #[cfg(feature = "native-oauth")]
    #[tokio::test]
    async fn onedrive_without_refresh_token_does_not_discover_or_attach_a_drive() {
        let tokens = quicksave_oauth::OAuthTokens {
            access_token: "synthetic-fresh-bearer".into(),
            refresh_token: None,
            expires_at: 1_900_000_000,
        };
        let mut fields = json!({});
        let error = attach_onedrive_fields(&mut fields, &tokens, |_| async {
            panic!("discovery must not run without a usable refresh token")
        })
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), dto::OAUTH_REFRESH_TOKEN_REQUIRED);
        assert_eq!(fields, json!({}));
    }

    #[cfg(not(feature = "native-oauth"))]
    #[test]
    fn disabled_oauth_has_no_browser_handoff_path() {
        assert!(!NativeOAuth.supports("box"));
        assert!(allowed_browser_url("https://account.box.com/api/oauth2/authorize").is_err());
    }
}
