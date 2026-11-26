// SPDX-License-Identifier: GPL-3.0-only

#[cfg(windows)]
fn main() {
    use quicksave_volume_flush::{service, VolumeGuid};
    fn run() -> std::io::Result<()> {
        let mut args = std::env::args_os().skip(1);
        let (Some(mode), Some(guid), Some(sid), None) =
            (args.next(), args.next(), args.next(), args.next())
        else {
            return Err(std::io::ErrorKind::InvalidInput.into());
        };
        if mode != "--service" {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let guid = guid.to_str().ok_or(std::io::ErrorKind::InvalidInput)?;
        let sid = sid.to_str().ok_or(std::io::ErrorKind::InvalidInput)?;
        service::run(VolumeGuid::parse(guid)?, sid)
    }
    if let Err(error) = run() {
        eprintln!("QuickSave volume-flush service refused startup or stopped ({:?}). Use the administrator provisioning runbook.", error.kind());
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("QuickSave volume-flush service requires Windows SCM.");
    std::process::exit(1);
}
