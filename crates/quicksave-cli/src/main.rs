// SPDX-License-Identifier: GPL-3.0-only
//! Terminal transport for the same native workspace used by the desktop.
mod workspace;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "quicksave",
    version,
    about = "QuickSave shared-storage workspace"
)]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Report the native platform and shared workspace entry point.
    Capabilities,
    /// Show platform-specific locations without opening a workspace.
    Directories,
    /// Read-only application discovery.
    Discover,
    /// Open a persistent JSON-lines workspace session on stdin/stdout.
    ///
    /// Requests use query, prepare, execute, or shutdown. Provider keys remain
    /// in the native vault. Keep the session open until operations finish.
    Workspace {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        home: PathBuf,
        /// Use an isolated workspace with an ephemeral vault and no host discovery.
        #[arg(long)]
        isolated: bool,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run(Arguments::parse()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("QuickSave: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(arguments: Arguments) -> Result<()> {
    let value = match arguments.command {
        Command::Capabilities => serde_json::json!({
            "platform": quicksave_platform::capabilities(),
            "integrations": quicksave_integrations::integration_capabilities(),
            "product": "QuickSave",
            "workspaceProtocol": "json-lines-v1",
            "storageImplementation": "noland-shared-storage",
            "legacyLocalRepositorySupported": false,
            "automaticRetention": false,
        }),
        Command::Directories => quicksave_platform::app_directories()?,
        Command::Discover => quicksave_integrations::discover_applications()?,
        Command::Workspace {
            data_dir,
            home,
            isolated,
        } => {
            return workspace::run(&data_dir, &home, isolated).await;
        }
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}
