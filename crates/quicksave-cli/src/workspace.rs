// SPDX-License-Identifier: GPL-3.0-only
//! CLI transport adaptation of apps/desktop/src-tauri/src/workspace.rs.
//! No capture, provider, repository, scheduling, or recovery implementation lives here.
use std::{
    io::{BufRead, Write},
    path::Path,
    sync::Arc,
    time::Instant,
};

use anyhow::{ensure, Context, Result};
use quicksave_control::workspace::{validate_query, Request, TicketStore, WorkspaceProofs};
use quicksave_service::WorkspaceService;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

const MAX_REQUEST_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum Message {
    Query {
        query: String,
        #[serde(default = "empty")]
        params: Value,
    },
    Prepare {
        action: String,
        #[serde(default = "empty")]
        params: Value,
    },
    Execute {
        ticket_id: Uuid,
    },
    Shutdown,
}

fn empty() -> Value {
    json!({})
}

// Provider/vault errors can carry private transport details. Like the desktop
// gateway, expose only the service's public diagnostic classification.
fn public_error(error: &anyhow::Error) -> String {
    if let Some(reason) = error.downcast_ref::<quicksave_service::IsolatedProviderConnection>() {
        return reason.to_string();
    }
    quicksave_service::provider_health_diagnostic(error)
        .unwrap_or("Workspace request failed. Review the selected scope and connection; no automatic retry was started.")
        .to_owned()
}

struct Session {
    service: Arc<WorkspaceService>,
    tickets: TicketStore<WorkspaceProofs>,
}

impl Session {
    async fn dispatch(&mut self, message: Message) -> Result<Value> {
        match message {
            Message::Query { query, params } => {
                validate_query(&query, &params)?;
                self.service.query(&query, params).await
            }
            Message::Prepare { action, params } => {
                self.tickets.check_capacity(Instant::now())?;
                let mut request = Request::new(&action, params)?;
                let scope = self
                    .service
                    .approval_scope(request.action().name(), request.params())
                    .await?;
                request.bind_scope(scope)?;
                let confirmation = request.confirmation_message()?;
                let proof = WorkspaceProofs::pin(&request)?;
                let ticket_id = self.tickets.issue(request, proof, Instant::now())?;
                Ok(json!({"ticketId":ticket_id,"confirmation":confirmation}))
            }
            Message::Execute { ticket_id } => {
                // Consume first, including failed scope verification. Execution
                // accepts no replacement parameters or caller-generated proofs.
                let mut ticket = self.tickets.consume(ticket_id, Instant::now())?;
                let scope = self
                    .service
                    .approval_scope(ticket.request.action().name(), ticket.request.params())
                    .await?;
                ticket.verify(&scope)?;
                let identities = ticket.proof.worker_identities()?;
                let fingerprint = ticket
                    .request
                    .native_scope()
                    .get("scopeFingerprint")
                    .cloned();
                let action = ticket.request.action().name();
                let mut params = ticket.request.take_params();
                if let Some(fingerprint) = fingerprint {
                    params["_scopeFingerprint"] = fingerprint;
                }
                if identities.as_array().is_some_and(|paths| !paths.is_empty()) {
                    params["_approvedPaths"] = identities;
                }
                let result = self.service.execute_authorized(action, params).await;
                // Retain pinned native handles through admission, just like the desktop.
                drop(ticket);
                result
            }
            Message::Shutdown => {
                self.service.shutdown().await?;
                Ok(json!({"shutdown":true}))
            }
        }
    }
}

/// Read at most one bounded frame, without allocating an unbounded input line.
fn read_message(reader: &mut impl BufRead) -> Result<Option<Message>> {
    let mut bytes = Vec::new();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Ok(Some(
                    serde_json::from_slice(&bytes).context("Invalid workspace JSON request")?,
                ))
            };
        }
        let end = buffer
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|index| index + 1);
        let count = end.unwrap_or(buffer.len());
        ensure!(
            bytes.len() + count <= MAX_REQUEST_BYTES,
            "Workspace request exceeds 1 MiB"
        );
        bytes.extend_from_slice(&buffer[..count]);
        reader.consume(count);
        if end.is_some() {
            return Ok(Some(
                serde_json::from_slice(&bytes).context("Invalid workspace JSON request")?,
            ));
        }
    }
}

pub async fn run(data: &Path, home: &Path, isolated: bool) -> Result<()> {
    ensure!(
        data.is_absolute() && home.is_absolute(),
        "Workspace and home paths must be absolute"
    );
    let service = if isolated {
        WorkspaceService::open_isolated(data, home).await?
    } else {
        WorkspaceService::open(data, home).await?
    };
    let mut session = Session {
        service,
        tickets: TicketStore::default(),
    };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let result = async {
        while let Some(message) = read_message(&mut input)? {
            let shutdown = matches!(message, Message::Shutdown);
            let response = session.dispatch(message).await;
            let done = shutdown && response.is_ok();
            let response = match response {
                Ok(value) => json!({"result":value}),
                Err(error) => json!({"error":public_error(&error)}),
            };
            serde_json::to_writer(&mut output, &response)?;
            writeln!(output)?;
            output.flush()?;
            if done {
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    // EOF never cancels a transfer or invents a successful shutdown. The native
    // service reports outstanding work; its durable journal remains authoritative.
    let shutdown = session.service.shutdown().await;
    result.and(shutdown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn isolated_session_uses_native_workspace_and_rejects_unknown_tickets() {
        let root = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(root.path()).unwrap();
        let home = root.join("home");
        std::fs::create_dir(&home).unwrap();
        let service = WorkspaceService::open_isolated(&root.join("state"), &home)
            .await
            .unwrap();
        let mut session = Session {
            service,
            tickets: TicketStore::default(),
        };
        let providers = session
            .dispatch(Message::Query {
                query: "provider_types".into(),
                params: empty(),
            })
            .await
            .unwrap();
        assert!(!providers.is_null());
        assert!(session
            .dispatch(Message::Execute {
                ticket_id: Uuid::new_v4()
            })
            .await
            .is_err());
        assert!(session.dispatch(Message::Prepare {
            action: "upload".into(),
            params: json!({"softwareId":"fixture","providerId":"fixture","_scopeFingerprint":"forged"}),
        }).await.is_err());
        assert_eq!(
            session.dispatch(Message::Shutdown).await.unwrap()["shutdown"],
            true
        );
    }

    #[test]
    fn transport_preserves_frames_and_rejects_execution_parameter_replacement() {
        let mut input = std::io::Cursor::new(
            b"{\"method\":\"query\",\"query\":\"dashboard\"}\n{\"method\":\"shutdown\"}\n",
        );
        assert!(matches!(
            read_message(&mut input).unwrap(),
            Some(Message::Query { .. })
        ));
        assert!(matches!(
            read_message(&mut input).unwrap(),
            Some(Message::Shutdown)
        ));
        assert!(read_message(&mut input).unwrap().is_none());
        let mut input = std::io::Cursor::new(format!(
            "{{\"method\":\"execute\",\"ticket_id\":\"{}\",\"params\":{{}}}}\n",
            Uuid::new_v4()
        ));
        assert!(read_message(&mut input).is_err());
    }

    #[test]
    fn transport_bounds_an_unterminated_frame() {
        let mut input = std::io::Cursor::new(vec![b' '; MAX_REQUEST_BYTES + 1]);
        assert!(read_message(&mut input).is_err());
    }

    #[test]
    fn service_failures_do_not_echo_private_details() {
        let error = anyhow::anyhow!("provider rejected private-token-fixture");
        assert!(!public_error(&error).contains("private-token-fixture"));
    }
}
