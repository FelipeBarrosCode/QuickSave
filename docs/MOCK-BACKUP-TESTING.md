# Repeatable upload → download → remote-delete testing

The fixture generator creates **real local files**, a nested folder and a runnable
macOS `.app`. It does not modify QuickSave state, read credentials or call a cloud
provider. Remote deletion uses QuickSave's existing No Land-derived authenticated
full-deletion engine, not a separate mock delete implementation.

## Generate a fresh fixture

From the QuickSave repository:

```sh
python3 scripts/mock_backup_fixture.py create --files 256 --kib 256
```

Use `--parent /absolute/private/test-directory` to choose the parent. Every run
creates a **new** private `quicksave-mock-*` directory; it never resets or overwrites
an existing fixture. Defaults generate 64 MiB of payloads split between the folder
and app, plus a 1 MiB standalone file, metadata and the executable. Payload blocks
are deterministic and mostly incompressible; they are not a model of every real
application's compression ratio.

The command prints paths for:

- `sources/Mock file.bin`: a single-file upload.
- `sources/Mock folder`: nested files, spaces, Unicode, an empty file and an empty
  folder.
- `sources/QuickSave Mock App.app`: a real Cocoa executable with Info.plist,
  settings and synthetic saved data in `Contents/Resources`. It never accesses
  another application's data. Command-Q quits it.
- `manifest.json`: expected paths, directory inventory, byte counts and SHA-256
  hashes, stored **outside** the selected upload sources.
- `restores/`: an initially empty location for restore destinations.

The app build requires macOS command-line developer tools. `--files-only` creates
the file/folder fixture without an app on other platforms. This is not native
Windows/Linux application or packaging acceptance.

## Exercise QuickSave

1. In **Backup**, use **Add files** for `Mock file.bin` and **Track folder** for
   `Mock folder`. Select these exact fixtures, then upload to your chosen test
   provider/repository.
2. The `.app` can also be tracked as an explicitly selected folder to test bundle
   bytes. For **whole-application discovery/enrollment**, manually place this new
   fixture in an application directory covered by your native tracking policy,
   then refresh/approve app tracking. Do not call a folder-only backup a complete
   application capture.
3. Wait for the native upload operation to complete. Record its duration, file
   count, bytes and checkpoint counters.
4. In **Restore**, select the provider and exact fixture backup, then
   **Download backup**. Choose a new empty destination under `restores/` and use
   **Create new**. Complete the native restore review.
5. Verify the actual restored file/folder/app root against the manifest:

   ```sh
   python3 scripts/mock_backup_fixture.py verify \
     --manifest /absolute/quicksave-mock-XXXX/manifest.json \
     --source folder \
     --restored "/absolute/path/to/restored/Mock folder"
   ```

   Use `--source file` or `--source app` for the other fixtures. Restore layouts
   can include logical-root directories: pass the directory corresponding to the
   original selected root, not an enclosing restore destination.
6. In **Restore**, select the exact backup and choose **Delete cloud backup**.
   Review provider, backup ID, logical/physical data and dependent backups.
   Confirm through the existing native confirmation. The page shows the exact
   deletion operation, its phase and terminal outcome.
7. Wait for **Remote backup deletion completed**. Catalog and pending-plan
   displays refresh at termination, not merely on submission. An interrupted or
   failed delete is shown as incomplete; some objects may already be removed.
   Local source and restored files remain.
8. Upload the same fixture again for warm/deduplicated scenarios, or generate a
   new fixture for independent runs. Compare only equivalent selections and
   repository states.

Full deletion removes the selected remote backup metadata and reclaimable packs.
It preserves packs required by retained backups and authenticated deletion
receipts. An empty entire cloud prefix is **not** the success criterion.

## Automated isolated checks

```sh
cd scripts
python3 -m unittest test_mock_backup_fixture -v
```

These tests validate deterministic generation and restore checking, including
same-length mutation, extra files, missing empty directories, symlinks and size
bounds. Their local copies test the verifier; they do not claim to exercise the
cloud transport.

Desktop tests exercise preview/confirmation, cancellation, dependency review,
read-only providers, missing operation identity, running/completed/failed delete
status and completion-driven catalog refresh. Storage `reclamation` tests exercise
actual full deletion and its interruption/shared-pack behavior against isolated
local repositories. Live cloud upload/download/deletion is a separate manual
acceptance run.

### Verification of this revision

- 165 desktop App/OperationDetails tests passed; TypeScript and frontend build passed.
- 3 generator/verifier tests passed.
- 23 storage reclamation tests and 2 service deletion tests passed.
- The opt-in real-rclone test also passed with an isolated local backend:
  selected payloads and empty bundle directories were removed; another backup's
  payload remained readable and its committed manifest remained available.
- The default 256-payload macOS fixture was generated and its Cocoa executable
  compiled successfully. No live cloud repository was used for these checks.

## Native pipeline timing without a cloud account

The opt-in service benchmark imports the generated mock **file contents** into a
fresh, bounded synthetic source with the real Tracker/CaptureController and
restart-only device authority. It also includes two small controller fixture
files. It measures capture/commit/tracker completion, native pipelined restore,
and full remote-object deletion using an isolated `LocalStorage` repository.
Restored bytes and unchanged local originals are independently checked.

```sh
QUICKSAVE_MOCK_SPEED_SOURCES=/absolute/temporary/quicksave-mock-XXXX/sources \
CARGO_TARGET_DIR="$PWD/apps/desktop/src-tauri/target" \
cargo test --locked --offline --target aarch64-apple-darwin \
  --config 'profile.test.opt-level=2' \
  --config 'profile.test.package."*".opt-level=3' \
  -p quicksave-service --lib mock_upload_restore_delete_speed \
  -- --ignored --nocapture --test-threads=1
```

Read the `QUICKSAVE_MOCK_SPEED` JSON line. Compilation and fixture setup are
excluded from the phase times; native selection preparation is reported
separately. The optimization levels match the desktop build. The benchmark's
content import does not test `.app` discovery or preserve the original mock's
executable mode/empty-directory layout; use the desktop round trip above for
those acceptance checks.

These are **local pipeline timings**, not cloud bandwidth, desktop interaction
latency or Drive upload/download results. The isolated desktop launch uses a
temporary workspace and memory-only vault and cannot use your saved provider
connections.

### December 13 local timing result

Optimized test profile (`opt-level=2`, dependencies `3`), one successful run:

| Measurement | Result |
| --- | --- |
| Imported mock corpus + two controller fixture files | 264 regular files / 68,222,101 bytes |
| Native selection preparation | 1.140 s |
| Capture, upload, commit and tracker completion | 36.659 s |
| Native pipelined restore and authenticated completion | 6.216 s |
| Explicit full deletion | 0.315 s |

All restored regular-file bytes matched, selected remote payloads were absent
after deletion, and source originals remained unchanged. Upload metrics recorded
68,218,314 object bytes written, 81 ms inside the provider upload timer, and zero
rclone invocations. Thus these results show meaningful **local capture overhead**,
not a network bottleneck or a cloud speed measurement. Stage timers can overlap;
they must not be added together.
