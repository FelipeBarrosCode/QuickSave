# Contributing to QuickSave

Thanks for your interest in improving QuickSave. Contributions should preserve
user data, make unsupported behavior explicit, and fit the project's current
architecture and development-preview status.

## Before you start

- For a substantial change, open an issue first to agree on scope.
- Check the README and relevant design/contract documents under `docs/`.
- Keep changes focused. Explain user-visible behavior, safety consequences, and
  platform-specific differences.
- Do not edit `upstream/no-land/`: it is a pinned, verified source snapshot.
  Changes derived from it belong in the active implementation and must retain
  the required provenance records.
- Do not access production provider accounts, real No Land state, credential
  stores, remote machines, or signing credentials during development or tests.
  Use isolated temporary directories and synthetic credentials only.
- Never include tokens, recovery keys, private user data, or unsanitized
  diagnostic reports in an issue, commit, test fixture, or pull request.

## Development and validation

Use the checked-in lockfiles and the tool versions documented in the README.
Useful local checks include:

```sh
python scripts/verify_repository.py
python -m unittest discover -s tests -v
cargo fmt --all -- --check
cargo test --locked --workspace --no-fail-fast -- --test-threads=1
cargo clippy --locked --workspace --all-targets -- -D warnings
```

For the desktop frontend:

```sh
cd apps/desktop
npm ci
npm run build
```

Some native checks require platform SDKs and can only be validated on their
target operating system. State exactly which commands and platforms you tested;
do not describe a cross-compile or a test on one OS as native acceptance on
another. The GitHub Actions workflows provide the authoritative CI matrix.

## Pull requests

1. Create a topic branch from `main`.
2. Make the smallest complete change and add or update tests and documentation.
3. Run relevant checks, then describe any checks you could not run.
4. Open a pull request against `main` with context, behavior changes, risk, and
   validation results.
5. Respond to review feedback and keep the change focused.

Before requesting review, confirm that:

- [ ] The change follows the architecture, safety, and data-preservation
  requirements in `AGENTS.md` and the relevant `docs/` contracts.
- [ ] Tests use isolated temporary data and do not require live accounts or
  credentials.
- [ ] User-facing behavior and unsupported cases are documented.
- [ ] Formatting, tests, and applicable checks pass, or limitations are stated.
- [ ] Copied or derived code has accurate provenance and its original notices
  are preserved.
- [ ] No secrets, generated build output, or unrelated changes are included.

## Licensing and provenance

Review the root `LICENSE`, the notices in the affected component, and
`docs/REUSE-AND-LICENSE.md` before contributing code. The repository currently
contains components with differing license notices, and the overall licensing
review is unresolved. Do not remove or replace existing notices, and do not
assume that every directory is covered by one license. There is currently no
Contributor License Agreement; maintainers may need to resolve licensing
questions before accepting or redistributing a contribution.

By submitting a contribution, you confirm that you have the right to submit it
and that you have identified any third-party material and applicable notices.
