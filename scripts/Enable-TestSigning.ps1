<#
.SYNOPSIS
    Prepares a TEST machine to run a test-signed Bastion build (CI artifacts).

.DESCRIPTION
    64-bit Windows only loads kernel drivers signed by Microsoft. CI builds are
    signed with a self-signed test certificate instead, which Windows accepts
    only in test-signing mode. This script:
      * imports the test certificate into LocalMachine\Root and
        LocalMachine\TrustedPublisher (so the binaries' signatures validate),
      * enables test signing (bcdedit /set testsigning on).
    A reboot is required afterwards. Secure Boot must be disabled in the
    firmware first, otherwise Windows refuses to enable test signing.

    Never use this on production machines: production builds must use an
    attestation-signed driver (see docs/INSTALL.md).

.PARAMETER CertificatePath
    The BastionTestSigning.cer file shipped next to the MSI in the CI artifact.

.PARAMETER Disable
    Reverts the changes: turns test signing off and removes the certificate.

.EXAMPLE
    .\Enable-TestSigning.ps1 -CertificatePath .\BastionTestSigning.cer
.EXAMPLE
    .\Enable-TestSigning.ps1 -CertificatePath .\BastionTestSigning.cer -Disable
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$CertificatePath,
    [switch]$Disable
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell prompt."
}

$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path $CertificatePath).Path)
if ($cert.Subject -notlike "*Bastion*") {
    throw "Unexpected certificate subject '$($cert.Subject)'; expected the Bastion test-signing certificate."
}
$stores = @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\TrustedPublisher")

if ($Disable) {
    foreach ($store in $stores) {
        Get-ChildItem $store | Where-Object Thumbprint -eq $cert.Thumbprint | Remove-Item
    }
    & bcdedit.exe /set testsigning off | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "bcdedit failed with exit code $LASTEXITCODE" }
    Write-Host "Test certificate removed and test signing disabled. Reboot to apply." -ForegroundColor Green
    return
}

$secureBoot = $false
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $false }  # legacy BIOS / unsupported
if ($secureBoot) {
    throw "Secure Boot is enabled. Disable it in the firmware (VM settings) first; Windows cannot enable test signing while it is on."
}

foreach ($store in $stores) {
    Import-Certificate -FilePath $CertificatePath -CertStoreLocation $store | Out-Null
}
Write-Host "Imported $($cert.Subject) ($($cert.Thumbprint)) into Root and TrustedPublisher."

& bcdedit.exe /set testsigning on | Out-Null
if ($LASTEXITCODE -ne 0) { throw "bcdedit failed with exit code $LASTEXITCODE" }
Write-Host "Test signing enabled. Reboot, then install the MSI." -ForegroundColor Green
