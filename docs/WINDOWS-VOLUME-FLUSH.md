<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Windows volume-flush broker

The permanent fix for ordinary-user writes on local NTFS/ReFS is an opt-in
Windows Service Control Manager (SCM) broker, manually provisioned by an
administrator. QuickSave stays unelevated. Neither QuickSave nor the NSIS
installer may register or start the broker, request elevation for it, or alter
application state to work around a missing barrier.

This runbook covers the broker and its two native clients. Administrator
provisioning is not automatic. These instructions are not installation or
runtime evidence. See [Windows build and validation status](WINDOWS-BUILD-PIPELINE.md).

## Durability and trust boundary

- The native Rust client must be used in both
  [`quicksave-platform`](../crates/quicksave-platform/src/windows/durability.rs)
  and the active Shared Storage fork's
  [`noland-snapshot`](../shared-storage/crates/noland-snapshot/src/windows.rs)
  Windows barriers. Resolve the volume GUID from the validated native directory
  handle and keep the existing volume identity checks. Try the actual raw volume
  first; use the broker only if opening that volume is denied by permissions.
  Do not fall back on an identity mismatch, unsupported filesystem, or a failed
  flush on a successfully opened raw handle.
- Run one LocalSystem service instance per approved physical volume, identified
  by its Windows volume GUID, not its drive letter. The SCM name is
  `QuickSaveVolumeFlush-<guid lowercase>`. The only arguments are
  `--service <36-character-volume-guid-without-braces> <user-sid>`. The service
  is fixed to that volume and one exact user SID: a local/domain account
  (`S-1-5-21-…`) or an Entra account (`S-1-12-1-…`). Do not use group, wildcard,
  or well-known SIDs as a substitute. A different fixed volume, including a
  restore destination, may need its own separately administrator-approved instance.
- The service accepts only bounded local flush requests on a private named pipe
  with a DACL restricted to LocalSystem and the configured user SID. It rejects
  remote clients and rechecks `TokenUser` after reading the request. The client
  does not have pipe-instance creation rights. Requests cannot supply paths,
  volume selectors, or handles. The filesystem type and volume serials are
  consistency checks: the broker queries the full 64-bit serial on the actual raw
  handle before it flushes. The client requires a session-zero pipe server and
  matches its PID to the running PID reported by SCM for the exact expected
  service. A name match alone is not
  authentication. Allow only the SCM status query needed by the client, not
  service configuration or lifecycle control for the ordinary user.
- Each successful acknowledgement means one real `FlushFileBuffers` completed
  on the configured volume for that request. Keep the pre- and post-publication
  barriers. A missing/stopped broker, PID mismatch, access denial, timeout, bad
  response, or failed flush is a durability error. Fail before publication when
  the pre-publication barrier fails; if the post-publication barrier fails, do
  not report the result as durably saved. A file-only flush, rename, or no-op
  is not a substitute.

## Build and verify the artifact

In an ordinary development shell on Windows, from the QuickSave repository root,
use the reviewed source and the MSVC toolchain for the approved host architecture:

```powershell
cargo build -p quicksave-volume-flush --features service --release --locked
```

The default output is `target/release/quicksave-volume-flush.exe` (without a
target-directory or target-triple override). The opt-in service executable is a
QuickSave workspace member, not a target in the audited Shared Storage fork.
If `--locked` rejects the build, stop and review the workspace and lockfile
changes; do not drop `--locked` to build an unreviewed privileged executable.

After a successful build, explicitly verify that the output is the expected
Windows executable for the host architecture and reviewed source/lock revision.
Review its runtime DLL dependencies and record its SHA-256 for the administrator
through a trusted local handoff:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'target/release/quicksave-volume-flush.exe'
```

A hash comparison identifies the reviewed artifact; it does not sign it or make
an unreviewed executable trustworthy. This runbook authorizes neither release
publication nor a signing identity. Preserve upstream license notices and the
GPL-3.0-only policy for new code pending owner/license review; see
[reuse and licensing](REUSE-AND-LICENSE.md).

## Manual administrator provisioning

Use only an explicitly authorized, disposable Windows VM for acceptance. Use
local NTFS/ReFS volumes with synthetic fixtures and disposable test accounts.
Do not access production machines, providers, credentials, vaults, repositories,
or existing QuickSave/No Land application state. The flush is volume-wide even
when the files under test are temporary.

1. In the intended **ordinary test user's** shell, run `whoami.exe /user` and
   record that user's exact SID. Do not use the SID from the administrator shell
   or infer it from a name. In the VM, use `mountvol.exe` to identify the approved
   fixture volume and its actual mount point. The script below uses
   `mountvol.exe <mount-point> /L` to read its GUID without changing mounts. Use
   the mount point itself, not an arbitrary fixture subdirectory. Do not guess a
   GUID or substitute a drive letter for one.
2. In an explicitly authorized **administrator** shell, use native-architecture
   PowerShell, not a WOW64 shell, and a trusted working directory. Locate the
   machine's actual Windows-managed Program Files known folder:

   ```powershell
   $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
   $installDir = Join-Path $programFiles 'QuickSaveVolumeFlush'
   $exe = Join-Path $installDir 'quicksave-volume-flush.exe'
   ```

   Confirm this is the real native Program Files, not a user-created lookalike
   or redirected/reparse path. Manually create the dedicated directory under
   its protected ACL and copy only the reviewed executable and any reviewed
   required DLLs into it. Never register or execute a LocalSystem service from
   the raw dev tree, a user profile, Downloads, or a writable staging directory.
   Do not overwrite an unknown existing installation.
3. Inspect ownership and effective ACLs on the executable, any DLLs, the
   installation directory, and their parent paths. Only trusted administrative
   principals may be able to modify, add, delete, or replace these files or paths,
   take ownership, or change the ACLs. Reject reparse points and user-writable DLL
   search locations, including any used working directory or `PATH` entry. An
   inherited ACL or Program Files spelling alone is not proof. On the installed
   run `Get-FileHash -Algorithm SHA256 -LiteralPath $exe` and compare it to
   the reviewed build digest before registration. Check the approved digests of
   any installed DLLs as well. Stop if verification fails.
4. In that same administrator shell, register a new demand-start service. Enter
   the verified mount point and exact SID when prompted. `New-Service` defaults
   to LocalSystem when no credentials are supplied. Quote the executable path
   inside the SCM image path; the validated GUID and SID contain no spaces.

   ```powershell
   $mountPoint = (Read-Host 'Approved fixture volume mount point').Trim()
   if ($mountPoint -notmatch '^[A-Za-z]:\\') { throw 'Enter a local drive or folder mount point' }
   $volumePath = mountvol.exe $mountPoint /L
   if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve the fixture volume' }
   $volume = [regex]::Match(($volumePath -join '').Trim(), '\A\\\\\?\\Volume\{([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})\}\\\z')
   if (-not $volume.Success) { throw 'Expected a mounted volume GUID path' }
   $guid = $volume.Groups[1].Value.ToLowerInvariant()
   $sid = (Read-Host 'Exact SID of the approved ordinary test user').Trim()
   if ($sid -cnotmatch '\AS-1-(?:5-21(?:-[0-9]+){4}|12-1(?:-[0-9]+){4})\z') {
       throw 'Expected an individual local/domain or Entra user SID'
   }
   $serviceName = "QuickSaveVolumeFlush-$guid"
   if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
       throw 'Service already exists; do not replace it'
   }
   $imagePath = '"{0}" --service {1} {2}' -f $exe, $guid, $sid
   New-Service -Name $serviceName -BinaryPathName $imagePath -StartupType Manual -ErrorAction Stop
   sc.exe qc $serviceName
   if ($LASTEXITCODE -ne 0) { throw 'Cannot verify SCM configuration' }
   ```

   Confirm that `BINARY_PATH_NAME` is the quoted protected executable followed
   by `--service`, the bare GUID, and the exact SID, and that
   `SERVICE_START_NAME` is `LocalSystem`. Start only after those checks pass:

   ```powershell
   Start-Service -Name $serviceName -ErrorAction Stop
   Get-Service -Name $serviceName
   ```

   A demand-start instance needs an administrator to start it again after a
   reboot. On an authorized installation, the administrator can choose
   `Set-Service -Name $serviceName -StartupType Automatic` to keep normal-mode
   QuickSave working across reboots. The desktop never starts or elevates it.
   Granting access to the service allows that account's local processes to
   request serialized, volume-wide flushes, not just the QuickSave process.

## Synthetic acceptance: ordinary user vs. elevated control

Use a fresh private temporary directory on the approved volume for each test
user/run; point both `TEMP` and `TMP` in each test shell there before launching
Cargo. Verify where the fixtures actually land. Build/cache dependencies first
in an ordinary shell; `--frozen` requires cached inputs and does not download or
update lockfiles. From the QuickSave repository root, the focused checks are:

```powershell
cargo test --frozen -p quicksave-platform --test safe_root_windows private_state_lock_compare_replace_and_no_overwrite_are_durable -- --exact --ignored --nocapture --test-threads=1
cargo test --frozen --manifest-path shared-storage/Cargo.toml -p noland-snapshot --lib source::windows::tests::no_replace_publication_is_handle_anchored_and_durable -- --exact --ignored --nocapture --test-threads=1
cargo test --frozen -p quicksave-service --lib --no-default-features windows_planner_to_tracker_persists_nonempty_installation_index -- --nocapture --test-threads=1
cargo test --frozen --manifest-path apps/desktop/src-tauri/Cargo.toml -- --test-threads=1
```

- **Ordinary user, broker stopped or absent:** Confirm raw volume open is denied
  (for example, OS error 5) and a write requiring the pre-publication barrier
  fails explicitly without publishing. A test that passes by accepting refusal,
  such as `durable_writes_use_a_real_barrier_or_fail_before_the_writer`, does not
  demonstrate a successful write.
- **Ordinary user, broker running:** Keep the same account unelevated and verify
  raw open is still denied. Require successful durable writes and reopen/readback
  on both backends, including nonempty installation-index persistence and the
  fork's no-replace publication check. Confirm the broker path and real flush
  acknowledgements, not just that SCM reports `Running`. An unapproved SID or
  volume must fail closed; a service-PID mismatch or failed flush must never be
  accepted as success. Exercise a separately approved destination explicitly if
  testing restore across volumes.
- **Elevated direct control, broker stopped:** In an explicitly authorized
  administrator test shell, confirm the direct raw-volume path can pass the same
  focused durability checks with fresh synthetic fixtures. Prepare the reviewed
  test executables with `cargo test --frozen … --no-run` in the ordinary shell.
  Run those executables from a verified administrator-controlled location with
  the corresponding test filters and harness flags. Do not elevate the desktop
  app or build from a user-writable checkout while elevated. This control does
  not establish ordinary-user broker support.

Confirm the intended tests actually ran (a zero-test filter is not evidence).
Record the Windows version, architecture, filesystem, token mode, and barrier
path for each result. These are proposed tests, not a live provisioning result,
a power-loss test, or acceptance of packaging, live backup/restore, or the full
Windows product.

## Remove the test service

Use the authorized administrator shell. Set `$serviceName` to the exact SCM
name recorded at registration if using a new shell. Recheck `sc.exe qc` before
removal so only the intended instance is affected:

```powershell
sc.exe qc $serviceName
```

After confirming the identity, stop and delete it:

```powershell
Stop-Service -Name $serviceName -ErrorAction Stop
sc.exe delete $serviceName
if ($LASTEXITCODE -ne 0) { throw 'SCM did not accept deletion' }
```

Close any open service handles and verify SCM no longer lists the instance.
Remove the dedicated broker files only after no remaining instance references
them. Clean up only the test fixtures you created; leave existing application
state, ACLs, vaults, and mounts untouched.
