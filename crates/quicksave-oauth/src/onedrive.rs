// SPDX-License-Identifier: GPL-3.0-only
//! Concrete signed-in-user drive discovery, without a user-guessed drive ID.

use crate::{
    token_valid,
    transport::{HttpTransport, HttpsTransport, MAX_TOKEN_BODY, TOKEN_TIMEOUT},
};
use anyhow::{anyhow, bail, ensure, Result};
use serde::Deserialize;
use std::{collections::BTreeSet, fmt};
use url::Url;

const FIRST: &str = "https://graph.microsoft.com/v1.0/me/drives?$select=id,name,driveType&$top=100";
const MAX_DRIVES: usize = 256;
const MAX_PAGES: usize = 8;

/// Native drive metadata only: no bearer token, URLs, raw account properties,
/// or serialization/Debug implementation.
pub struct OneDriveChoice {
    pub drive_id: String,
    pub drive_type: String,
    pub name: String,
}

#[derive(Clone, Copy, Debug)]
enum DriveDiscoveryFailure {
    Empty,
    Ambiguous,
    Unsupported,
    Unverified,
}

impl fmt::Display for DriveDiscoveryFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "No accessible OneDrive drive was found; no provider was connected.",
            Self::Ambiguous => "Multiple OneDrive drives are available; native sign-in requires exactly one drive. No provider was connected.",
            Self::Unsupported => "OneDrive returned an unsupported drive type.",
            Self::Unverified => "QuickSave could not verify the available OneDrive drives. No provider was connected.",
        })
    }
}

impl std::error::Error for DriveDiscoveryFailure {}

pub(crate) fn validate_endpoint(endpoint: &str) -> Result<()> {
    ensure!(
        endpoint.len() <= 8192,
        "The OneDrive continuation URL is oversized."
    );
    let url =
        Url::parse(endpoint).map_err(|_| anyhow!("The OneDrive continuation URL is invalid."))?;
    ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("graph.microsoft.com")
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.path() == "/v1.0/me/drives",
        "The OneDrive continuation URL is not allowed."
    );
    ensure!(
        url.query_pairs().all(|(key, _)| matches!(
            key.as_ref(),
            "$select" | "$top" | "$skiptoken" | "$skipToken" | "$skip"
        )),
        "The OneDrive continuation query is not allowed."
    );
    Ok(())
}

#[derive(Deserialize)]
struct Drive {
    id: String,
    #[serde(rename = "driveType")]
    drive_type: String,
    #[serde(default)]
    name: String,
}
#[derive(Deserialize)]
struct Page {
    value: Vec<Drive>,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
}

pub async fn discover_onedrive_drives(access_token: &str) -> Result<Vec<OneDriveChoice>> {
    ensure!(
        token_valid(access_token),
        "The native OneDrive access token is invalid."
    );
    discover_with_transport(access_token, &HttpsTransport::new()?).await
}

/// Return a concrete drive only when the full, read-only listing has exactly one.
pub async fn discover_onedrive_drive(access_token: &str) -> Result<(String, String)> {
    select_single_drive(discover_onedrive_drives(access_token).await)
}

fn select_single_drive(discovery: Result<Vec<OneDriveChoice>>) -> Result<(String, String)> {
    let mut choices = discovery
        .map_err(|error| {
            error
                .downcast_ref::<DriveDiscoveryFailure>()
                .copied()
                .unwrap_or(DriveDiscoveryFailure::Unverified)
        })?
        .into_iter();
    let choice = choices.next().ok_or(DriveDiscoveryFailure::Empty)?;
    ensure!(choices.next().is_none(), DriveDiscoveryFailure::Ambiguous);
    Ok((choice.drive_id, choice.drive_type))
}

async fn discover_with_transport(
    access_token: &str,
    transport: &dyn HttpTransport,
) -> Result<Vec<OneDriveChoice>> {
    ensure!(
        token_valid(access_token),
        "The native OneDrive access token is invalid."
    );
    let mut endpoint = FIRST.to_owned();
    let mut visited = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut choices = Vec::new();
    for _ in 0..MAX_PAGES {
        validate_endpoint(&endpoint)?;
        ensure!(
            visited.insert(endpoint.clone()),
            "The OneDrive metadata continuation repeated."
        );
        let reply = tokio::time::timeout(TOKEN_TIMEOUT, transport.graph(&endpoint, access_token))
            .await
            .map_err(|_| anyhow!("The native OneDrive metadata request timed out."))?
            .map_err(|_| anyhow!("The native OneDrive metadata request failed."))?;
        ensure!(
            reply.status == 200,
            "OneDrive drive discovery was not authorized or is unavailable."
        );
        ensure!(
            reply.body.len() <= MAX_TOKEN_BODY,
            "The OneDrive metadata response exceeded its size limit."
        );
        let page: Page = serde_json::from_slice(&reply.body)
            .map_err(|_| anyhow!("OneDrive returned invalid drive metadata."))?;
        ensure!(
            page.value.len() <= MAX_DRIVES - choices.len(),
            "OneDrive returned too many drives."
        );
        for drive in page.value {
            ensure!(
                !drive.id.is_empty()
                    && drive.id.len() <= 1024
                    && drive.id.is_ascii()
                    && !drive
                        .id
                        .bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                    && !drive.id.contains(['/', '\\', '?', '#'])
                    && ids.insert(drive.id.clone()),
                "OneDrive returned an invalid or duplicate drive identity."
            );
            ensure!(
                matches!(
                    drive.drive_type.as_str(),
                    "personal" | "business" | "documentLibrary"
                ),
                DriveDiscoveryFailure::Unsupported
            );
            ensure!(
                drive.name.len() <= 512 && !drive.name.chars().any(char::is_control),
                "OneDrive returned an invalid drive name."
            );
            choices.push(OneDriveChoice {
                drive_id: drive.id,
                drive_type: drive.drive_type,
                name: drive.name,
            });
        }
        match page.next {
            Some(next) => endpoint = next,
            None => {
                ensure!(!choices.is_empty(), DriveDiscoveryFailure::Empty);
                return Ok(choices);
            }
        }
    }
    bail!("OneDrive drive discovery exceeded its page limit; no partial selection was accepted.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::TokenReply;
    use std::{future::Future, pin::Pin, sync::Mutex};
    use zeroize::Zeroizing;

    struct Fake {
        pages: Mutex<Vec<String>>,
        requests: Mutex<Vec<String>>,
    }
    impl HttpTransport for Fake {
        fn exchange<'a>(
            &'a self,
            _: &'static str,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<TokenReply>> + Send + 'a>> {
            Box::pin(async { bail!("token exchange must not run for metadata") })
        }
        fn graph<'a>(
            &'a self,
            endpoint: &'a str,
            bearer: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<TokenReply>> + Send + 'a>> {
            Box::pin(async move {
                assert_eq!(bearer, "synthetic-bearer");
                self.requests.lock().unwrap().push(endpoint.to_owned());
                let body = self.pages.lock().unwrap().remove(0);
                Ok(TokenReply {
                    status: 200,
                    body: Zeroizing::new(body.into_bytes()),
                })
            })
        }
    }

    #[tokio::test]
    async fn selects_real_discovered_identity_without_manual_ids_or_account_projection() {
        let fake = Fake {
            pages: Mutex::new(vec![
                r#"{"value":[{"id":"synthetic-drive","driveType":"personal","name":"Drive","owner":{"secret":"not projected"}}]}"#.into(),
            ]),
            requests: Mutex::default(),
        };
        let (drive_id, drive_type) =
            select_single_drive(discover_with_transport("synthetic-bearer", &fake).await).unwrap();
        assert_eq!(drive_id, "synthetic-drive");
        assert_eq!(drive_type, "personal");
        assert_eq!(fake.requests.lock().unwrap().as_slice(), [FIRST]);
    }

    #[tokio::test]
    async fn a_second_drive_on_a_later_page_refuses_the_entire_selection() {
        let next = "https://graph.microsoft.com/v1.0/me/drives?$skiptoken=synthetic";
        let fake = Fake {
            pages: Mutex::new(vec![
                serde_json::json!({"value":[{"id":"first","driveType":"personal"}],"@odata.nextLink":next}).to_string(),
                r#"{"value":[{"id":"second","driveType":"documentLibrary"}]}"#.into(),
            ]),
            requests: Mutex::default(),
        };
        let error = select_single_drive(discover_with_transport("synthetic-bearer", &fake).await)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Multiple OneDrive drives are available; native sign-in requires exactly one drive. No provider was connected."
        );
        assert_eq!(fake.requests.lock().unwrap().as_slice(), [FIRST, next]);
    }

    #[tokio::test]
    async fn empty_invalid_duplicates_and_external_continuations_fail_without_partial_success() {
        let unverified =
            "QuickSave could not verify the available OneDrive drives. No provider was connected.";
        for (body, expected) in [
            (
                r#"{"value":[]}"#,
                "No accessible OneDrive drive was found; no provider was connected.",
            ),
            (
                r#"{"value":[{"id":"x","driveType":"unsupported"}]}"#,
                "OneDrive returned an unsupported drive type.",
            ),
            (
                r#"{"value":[{"id":"x","driveType":"personal"},{"id":"x","driveType":"personal"}]}"#,
                unverified,
            ),
            (
                r#"{"value":[{"id":"x","driveType":"business"}],"@odata.nextLink":"https://evil.invalid/collect"}"#,
                unverified,
            ),
        ] {
            let fake = Fake {
                pages: Mutex::new(vec![body.into()]),
                requests: Mutex::default(),
            };
            let error =
                select_single_drive(discover_with_transport("synthetic-bearer", &fake).await)
                    .unwrap_err();
            assert_eq!(format!("{error:#}"), expected);
            assert_eq!(fake.requests.lock().unwrap().as_slice(), [FIRST]);
        }
    }
}
