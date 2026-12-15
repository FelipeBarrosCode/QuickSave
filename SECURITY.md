# Security Policy

## Project status

QuickSave is a development preview, not a production release. Security support
is best effort, with no guaranteed response or remediation timeline. Do not use
preview builds as the sole protection for irreplaceable data.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through the repository's
GitHub **Security** tab using **Report a vulnerability**:

<https://github.com/FelipeBarrosCode/QuickSave/security/advisories/new>

If private vulnerability reporting is unavailable, contact a maintainer
privately through GitHub and request a secure reporting channel. Do not disclose
the issue in a public issue, discussion, pull request, or commit before
coordinating disclosure.

Include the affected version or commit, platform, impact, and a minimal
reproduction where safe. Do not send real recovery keys, provider credentials,
private user data, or production repository contents. Use synthetic data for
demonstrations.

Maintainers will acknowledge reports as time permits, investigate in good
faith, and coordinate a fix and disclosure with the reporter. No response-time
guarantee is offered.

## Scope and safe testing

Security reports may cover data confidentiality and integrity, key handling,
path confinement, restore/deletion safety, provider authorization, and the
desktop/CLI trust boundaries.

Do not test against live provider accounts, production repositories, remote
machines, or another person's device or data. Avoid denial-of-service, data
destruction, credential harvesting, and privacy violations. Stop testing if you
encounter real user data or credentials and report the exposure privately.

## Supported versions

There are no production releases or formal long-term support versions at this
time. Maintainers prioritize the current `main` branch; older preview builds may
not receive fixes.
