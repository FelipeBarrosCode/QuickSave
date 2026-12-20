<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Desktop builds and tests

On `main`, `.github/workflows/release.yml` starts planning, validation and the
desktop matrix in parallel. It is the single push workflow for those checks.
`ci.yml` and `desktop-build.yml` also run directly on `dev` pushes, PRs and
manual dispatch. The same-repository `dev` → `main` PR supersedes an in-flight
`dev` push. Each deployment has its own validation and matrix concurrency groups.
`.github/desktop-targets.json` defines six native targets plus Windows x86/WOW64:

| OS | Architecture | Runner | Packages |
| --- | --- | --- | --- |
| Windows | x86 (32-bit, WOW64 tests) | windows-2025 x64 | unsigned NSIS installer |
| Windows | x64 | windows-2025 | unsigned NSIS installer |
| Windows | ARM64 | windows-11-arm | unsigned NSIS installer |
| macOS | Intel x64 | macos-15-intel | unsigned app in DMG |
| macOS | Apple Silicon ARM64 | macos-15 | unsigned app in DMG |
| Linux | x64 | ubuntu-24.04 | DEB and RPM |
| Linux | ARM64 | ubuntu-24.04-arm | DEB and RPM |

Runner labels are from the
[GitHub-hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
Standard-runner availability depends on GitHub and account policy; private
repositories consume included minutes and can incur charges under account
billing settings. This workflow does not provision larger or self-hosted runners.
Each target gets separate test and unsigned packaging runners. All 14 jobs can
start after preparation, subject to runner availability. Debug and release
outputs no longer compete for disk space. Cargo uses available parallelism for
compilation; native tests still run single-threaded. Failures do not cancel
other platforms.

Only `main` pushes populate the Rust build caches. Test jobs share unoptimized
dependencies across the workspace and Tauri manifests. Release builds use a
separate exact key for the target, compiler, desktop lockfile, manifest and
Cargo configuration. The unsigned packaging job removes all local path crates
before saving third-party release dependencies. Signing jobs only read this
cache. No test outputs, helper, bundle, signing state or Cargo home are part of
it. A miss results in normal locked compilation. RustSec caches its pinned
tool separately and still checks all three lockfiles against current advisories.

## Test gates

`.github/workflows/ci.yml` provides an independent validation gate:
Python/provenance guards, workspace formatting, strict Clippy, native
workspace tests and isolated CLI smoke tests. Its Linux jobs install the native
libelf/DBus/OpenSSL headers too. An all-green desktop matrix alone does not mean
validation passed.

The CLI's `localRepositorySupported` capability is separate from native
filesystem durability and desktop Shared Storage support. On Windows the
legacy local CLI format remains unsupported: smoke tests require explicit
refusal with no recovery-key creation or repository mutation, not a round-trip
claim.

The preparation job verifies upstream/fork provenance and runs Python tests,
including matrix completeness and native-host guard tests. For each target:

1. Confirms Python's OS/architecture and the Rust host match the native target.
   The separate x86 job explicitly validates x64 Windows/WOW64 execution; it
   builds and executes real 32-bit test binaries, not just cross-checking them.
   Neither mode allows an x64 process to impersonate ARM64.
2. Re-verifies provenance on the target filesystem.
3. The test job installs locked frontend dependencies, runs frontend tests,
   typechecks/builds, executes all Rust workspace targets/tests with one test
   thread, tests the Windows service protocol where applicable and runs desktop unit tests.
4. In parallel the package job builds the frontend via Tauri's before-build
   command and creates all unsigned release packages with locked dependencies.

No `continue-on-error`, test filter, or `--ignored` is used. Existing explicitly
ignored tests remain ignored and are visible in the logs; this is not a claim
that they passed. Tests use isolated temporary fixtures/injected authority, not
real providers, No Land state, account vaults or remote provisioning.
Known native limitations may produce real failures on a new platform; these must
be fixed or documented rather than converting the job into a compilation-only
success.

Packages and test evidence appear under the workflow run's **Artifacts**.
Frontend JUnit and Rust test logs are uploaded even when later steps fail.
Unsigned packages can appear before tests finish. Treat them as candidates:
missing packages fail the job, and both matrices must pass for the required
desktop check. Artifacts expire after seven days.

## Scope and limitations

This is the three desktop OS families on x64/ARM64 plus Windows x86, **not every
OS or CPU ever made**. There are no Android/iOS, 32-bit Linux/ARM, RISC-V, BSD, musl, or old-OS
acceptance claims. There is no separate macOS universal binary; both architectures
have their own natively tested package.

These jobs do not perform GUI installation/launch acceptance, real credential
vault authorization, cloud backup/restore, signing, notarization, or publishing a
GitHub Release. Unsupported runtime capabilities must still fail explicitly.
A seven-target green build is not whole Shared Storage acceptance.

## Hourly monitoring

`.github/workflows/ci-health.yml` checks the latest `release.yml` main push hourly
(minute 17, UTC, subject to GitHub scheduling delays) or on manual dispatch.
It reports every job and fails if the latest completed main build failed, was
cancelled, or has no matching run. A running build is explicitly reported as
unconfirmed, not as all-green. This read-only check does not rebuild the matrix,
push fixes, access credentials, publish releases, or pretend to be an autonomous
coding agent. Fixing failures still requires an active agent session.

## Promotion and release setup

Use `feature → dev → main`. Bootstrap `dev` from `main`, merge the workflow changes into `dev`, then promote that branch. GitHub cannot prevent opening a PR by head branch. Once on the default branch, `main-source.yml` closes other PRs to main without checking out their code. The regular PR workflow also fails the source check for a fork or any branch other than exactly `dev`.

After bootstrap, run `python3 scripts/require-promotion-checks.py` to preview, then append `--apply` to add the required GitHub Actions checks to `main` without replacing existing rules. Verify all three checks on the next promotion. Keep workflow edits under trusted review; GitHub binds these check names to the Actions app, not to a particular workflow file. Do not approve signing or publication for unreviewed changes.

CI follows No Land’s `.github/workflows/_tests.yml` state-agent workspace pattern, targeting the active `shared-storage/Cargo.toml` with native-host features, not the upstream snapshot. The storage job is isolated because some fixture tests write crate-local `target/` trees. Run it on a disposable clean source copy locally; never relax the provenance check to ignore generated files. `security.yml` runs via CI and daily: Gitleaks, RustSec on all three active lockfiles, and npm audit including development dependencies (high or above blocks). No inherited advisory exemptions.

## Protected environments

In [GitHub Environments](https://github.com/FelipeBarrosCode/QuickSave/settings/environments), restrict each environment to the **branch** `main` only and disallow admin bypass. Signing is automatic after validation and both desktop matrices pass. Require owner approval on `release` for publication. Use environment secrets, never repository-wide credentials. Configure these values out of band:

| Environment | Secrets | Variables |
| --- | --- | --- |
| `macos-signing` | `APPLE_CERTIFICATE` (base64 Developer ID Application PKCS#12 including private key), `APPLE_CERTIFICATE_PASSWORD`, `APPLE_TEAM_ID`, `APPLE_ID`, `APPLE_PASSWORD` (app-specific password) | none |
| `windows-signing` | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `TRUSTED_SIGNING_ENDPOINT`, `TRUSTED_SIGNING_ACCOUNT_NAME` | `TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME`, `WINDOWS_PUBLISHER_SUBJECT` (exact Authenticode certificate subject) |
| `linux-signing` | `GPG_PRIVATE_KEY_BASE64` (base64 exported protected signing key), `GPG_PASSPHRASE` | `GPG_FINGERPRINT` (full fingerprint; distribute the corresponding public key separately) |
| `release` | none; only the publish job requests `contents: write` | none |

For example, from QuickSave use `gh secret set APPLE_ID --env macos-signing` for a hidden prompt. Pipe the certificate directly with `base64 < /secure/path/DeveloperID.p12 | gh secret set APPLE_CERTIFICATE --env macos-signing`. Never paste credentials into issues, chat, or workflow inputs. Limit Azure signing permission to the intended profile. Apple keychains use random temporary passwords. Updater artifacts remain disabled; these are OS/package signatures, not an updater feed.

## Deploy QuickSave desktop

1. Align stable `major.minor.patch` versions in desktop `package.json`, `package-lock.json`, `src-tauri/Cargo.toml`, and `tauri.conf.json`; refresh Cargo locks. Review licensing, platform acceptance, dependency findings and the exact `main` SHA before release.
2. A push to `main` automatically starts staging. For a manual rebuild dispatch `release.yml` on `main` with `publish` off. Windows and macOS sign the helper **before** compiling local code so its runtime hash includes the signature. Linux downloads the same run's unsigned artifact by target and SHA, verifies its digest and exact package inventory, and signs the DEB and RPM bytes directly. Staging uses real signing services (possibly billable) and submits the macOS application and DMG to Apple. It uploads signed artifacts and a verified `release-checksums` inventory for seven days without publishing. Inspect and install-test on each OS.
3. To publish, dispatch with `publish` enabled. This rebuilds; inspect this run’s signed artifacts before approving `release`. The job checks nine packages, four detached Linux signatures and SHA-256 inventory, refuses stale main or an existing version tag, then creates the tag and GitHub Release. If upload fails after tagging, inspect the existing tag and draft before recovery; never move a published tag. No server or package registry deployment is involved.
