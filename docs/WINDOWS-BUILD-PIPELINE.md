<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Windows build pipeline (now part of desktop CI)

Windows x64 and ARM64 are now included in
`.github/workflows/desktop-build.yml`. See
[DESKTOP-BUILD-PIPELINE.md](DESKTOP-BUILD-PIPELINE.md) for the full native test and
packaging matrix. The former Windows-only workflow was replaced, not duplicated.

For each Windows target, separate test and packaging jobs verify the pinned
upstream/fork. Frontend, native Rust workspace and desktop unit tests run in
parallel with the unsigned NSIS build using Tauri and the matching MSVC target.
Artifacts are named `quicksave-windows-<arch>-unsigned-<commit>` and kept for 7
days. Download it from the successful workflow run's **Artifacts** section.

This does not publish a GitHub Release, sign an executable, configure a provider,
access user credentials, or execute remote provisioning code. No signing secrets
are needed. Windows/SmartScreen may warn about the unsigned installer. The NSIS
installer does not provision or elevate the Windows volume-flush broker; see the
[separate administrator runbook](WINDOWS-VOLUME-FLUSH.md).

A successful build is compilation/packaging evidence, not native backup/restore,
credential-vault, process-observation, or whole-feature acceptance. Known
unsupported Windows capabilities must continue to fail explicitly. The workflow
has not been executed until it is pushed to the chosen GitHub repository.

## Local Windows debug build (no installer)

From the QuickSave root on Windows, with Python 3.11+, the Rust/MSVC toolchain,
WebView2, and locked Cargo dependencies already available locally:

```powershell
Set-Location apps/desktop
npm run build
Set-Location ../..
python scripts/build_windows_desktop.py
```

Build the frontend using an existing `npm ci` install (Node 22.12 or newer).
The helper uses `cargo build --frozen` with the desktop manifest and existing
`dist` assets; it neither installs dependencies nor runs the app. By default it
omits `--target` and reuses the installed Rust host's artifacts under
`target/optimized-desktop/debug/`. This does not stop an older app running from
another target directory. If the desired output exe is itself in use, choose
another `--target-dir` or close that copy before building.

To choose a different architecture, pass `--target x86_64-pc-windows-msvc`,
`--target i686-pc-windows-msvc`, or `--target aarch64-pc-windows-msvc`. An explicit
target requires the corresponding installed Rust target and MSVC tools for a
build and uses Cargo's separate `target/optimized-desktop/<triple>/debug/`
layout, even if the triple is the same as the host. Use an explicit target if
your Cargo configuration overrides the target or compiler. `--target-dir`
overrides the shared output and cache root. Use a trusted local checkout and
output directory, and avoid building or staging into the same output concurrently.

To validate staging without running Cargo or rebuilding the frontend:

```powershell
python scripts/build_windows_desktop.py --stage-only
```

The helper reuses the architecture-specific ZIP in
`target/optimized-desktop/rclone-cache/` if present, or downloads the exact
rclone v1.76.0 ZIP from `https://downloads.rclone.org` over HTTPS without
following redirects. Supply `--rclone-zip <local-zip-path>` to use an explicitly
approved archive, or `--offline` to require a cached or explicit ZIP. Both
sources must match the same [published ZIP SHA-256 pins][rclone-sums] checked
into the script. Invalid explicit or cached inputs fail rather than falling back
to the network. Only the exact `rclone.exe` member is staged as
`resources/rclone.exe` beside the intended debug executable. The helper prints
the executable's SHA-256 and sets `QUICKSAVE_WINDOWS_RCLONE_SHA256` in the Cargo
child environment so the new desktop executable can authenticate that resource.
Staging alone does **not** add the compiled pin to an existing desktop exe. A
plain `cargo build` without the pin can overwrite the same debug executable
with one that launches but stops before opening the OAuth browser. For a
provider-capable rebuild using the cached package, run
`python scripts/build_windows_desktop.py --offline`.

These commands do not configure providers, read app state, or validate installer
packaging or runtime provider behavior. The local helper does not modify desktop CI.

[rclone-sums]: https://downloads.rclone.org/v1.76.0/SHA256SUMS

## Local discovery validation

The Windows approved discovery implementation has synthetic native-handle tests
for registry records, bounded partial inventories, exact installation scopes,
path casing, junction rejection, metadata reads, and tracking containment. No
live registry, application data, account, or credential store is used by these
tests. Native package enumeration and reviewed Win32 save/config mappings remain
unsupported; successful installation discovery does not imply whole-app coverage.

Commands and results from the local Windows session:

- `cargo test -p quicksave-integrations --locked`: 29 passed. The junction test
  ran; symlink assertions could not run without symlink privilege.
- `cargo test -p quicksave-tracking --lib --locked`: 18 passed.
- `cargo test -p quicksave-service --lib --no-default-features --locked`:
  67 passed, 13 failed at the existing NTFS/ReFS volume-flush permission barrier.
  The new planner-to-tracker persistence test is among the failures; actual
  nonempty index persistence and reopening are not verified by this session.
- Frontend `npm test`: 194 passed; `npm run build`: passed with the unsupported
  Node 20.14 warning. Use the README prerequisite of Node 22.12 or newer.
- The initial desktop check timed out after 120 seconds. A subsequent
  `cargo check --locked --manifest-path apps/desktop/src-tauri/Cargo.toml`
  completed successfully with a 600-second allowance.
- `cargo build --frozen --manifest-path apps/desktop/src-tauri/Cargo.toml`:
  passed and produced the debug desktop executable. Existing dead-code warnings
  remain. This was not an installer build or GUI acceptance run.
- `cargo test --frozen --manifest-path apps/desktop/src-tauri/Cargo.toml`:
  3 passed (including both public error-reporting tests), 5 failed during
  temporary workspace creation with the same volume-flush permission denial.
- `cargo test --frozen -p quicksave-platform --test safe_root_windows durable_writes_use_a_real_barrier_or_fail_before_the_writer -- --exact --nocapture --test-threads=1`:
  passed. This test permits correct refusal before the writer runs; it is not
  evidence of successful writes in this session.
- Native process-token inspection reported Medium Mandatory Level and the
  Administrators group as deny-only: the validation process was not elevated.

The volume barrier deliberately fails before publishing durable state when the
process cannot obtain volume-flush permission. Do not replace it with a no-op
or a file-only flush to make tests pass. Native acceptance requires a deliberately
authorized Windows test environment with that permission and isolated temporary
fixtures. No elevated process or permission changes were attempted here.

## Completing native durability acceptance

The current protocol opens the actual local volume for read/write and calls
`FlushFileBuffers` before and after publication. Opening that volume fails with
OS error 5 in the ordinary-user session. Flushing only a file, assuming atomic
rename implies durability, or changing fixture ACLs is not an equivalent barrier.
The existing-workspace vault format and access checks are read-only and do not
require a volume flush. Initial workspace creation and starting the writable
native engine still require the real barrier. The active Shared Storage fork
also has a volume-flush prerequisite, so changing only the platform wrapper
would not resolve the product-wide requirement.

The permanent ordinary-user fix is the manually administrator-provisioned
[Windows SCM volume-flush broker](WINDOWS-VOLUME-FLUSH.md), with native Rust
clients in both durability backends. The runbook covers the separate helper
build and synthetic acceptance on isolated NTFS/ReFS fixtures: ordinary-user
refusal without the broker, ordinary-user success through it, and an elevated
direct-flush control. The elevated control is not a deployment solution. No
broker provisioning or elevated durability test was performed in this session.
