# SPDX-License-Identifier: GPL-3.0-only
param([Parameter(Mandatory)][string]$Path, [switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
$file = (Resolve-Path -LiteralPath $Path).Path
if (-not $VerifyOnly) {
    Import-Module ArtifactSigning -RequiredVersion 0.1.8
    Invoke-ArtifactSigning -Endpoint $env:TRUSTED_SIGNING_ENDPOINT `
        -CodeSigningAccountName $env:TRUSTED_SIGNING_ACCOUNT_NAME `
        -CertificateProfileName $env:TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME `
        -Files $file -FileDigest SHA256 -TimestampDigest SHA256 `
        -TimestampRfc3161 'http://timestamp.acs.microsoft.com' -ExcludeEnvironmentCredential $false
}
$sig = Get-AuthenticodeSignature -LiteralPath $file
if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or
    $sig.SignerCertificate.Subject -ne $env:WINDOWS_PUBLISHER_SUBJECT) {
    throw "Invalid, untimestamped or unexpected publisher signature on $file"
}
