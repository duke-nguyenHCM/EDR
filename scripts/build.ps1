<#
.SYNOPSIS
    Builds Bastion Endpoint Security: user-mode binaries (CMake + vcpkg), the
    kernel driver (WDK) and the MSI package (WiX Toolset v5).

.EXAMPLE
    # full build with a self-signed test certificate (for test-signing machines)
    $env:VCPKG_ROOT = "C:\vcpkg"
    .\scripts\build.ps1 -TestSign

.EXAMPLE
    # production signing with a certificate from the CurrentUser\My store
    .\scripts\build.ps1 -CertThumbprint 0123456789ABCDEF... -TimestampUrl http://timestamp.digicert.com

.EXAMPLE
    # package an attestation-signed driver returned by Microsoft Partner Center;
    # the driver keeps Microsoft's signature, everything else is signed with your certificate
    .\scripts\build.ps1 -Steps stage,sign,msi -SignedDriver .\signed\BastionDrv.sys `
        -CertThumbprint 0123456789ABCDEF... -TimestampUrl http://timestamp.digicert.com

.NOTES
    Requirements: Visual Studio 2022 (Desktop C++), Windows Driver Kit, CMake,
    vcpkg (VCPKG_ROOT), .NET SDK + "dotnet tool install --global wix --version 5.0.2",
    Python 3.
#>
param(
    [string]$Configuration = "Release",
    [int]$BuildNumber = 0,
    [string[]]$Steps = @("configure", "build", "test", "driver", "stage", "sign", "msi"),
    [switch]$TestSign,
    [string]$CertThumbprint = "",
    [string]$TimestampUrl = "",        # RFC 3161 timestamp server (recommended for production)
    [string]$SignedDriver = "",        # Microsoft-signed BastionDrv.sys to package instead of the build output
    [string]$VcpkgRoot = $env:VCPKG_ROOT
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Root "out"
$BuildDir = Join-Path $Out "build"
$Stage = Join-Path $Out "stage"
$Dist = Join-Path $Out "dist"
if ($Steps.Count -eq 1 -and $Steps[0] -like "*,*") { $Steps = $Steps[0].Split(",") }

function Step([string]$name) { return $Steps -contains $name }
function Exec([string]$what, [scriptblock]$cmd) {
    Write-Host "==> $what" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$what failed with exit code $LASTEXITCODE" }
}

# Product version from the single source of truth.
$header = Get-Content (Join-Path $Root "src\common\bastion_version.h") -Raw
$major = [regex]::Match($header, "BST_VERSION_MAJOR (\d+)").Groups[1].Value
$minor = [regex]::Match($header, "BST_VERSION_MINOR (\d+)").Groups[1].Value
$patch = [regex]::Match($header, "BST_VERSION_PATCH (\d+)").Groups[1].Value
# MSI compares only the first three fields: fold the build number into the third.
$MsiVersion = "$major.$minor.$([int]$patch * 1000 + $BuildNumber)"
$FileVersion = "$major.$minor.$patch.$BuildNumber"
Write-Host "Bastion Endpoint Security $FileVersion (MSI $MsiVersion)"

if (Step "configure") {
    if (-not $VcpkgRoot) { throw "Set VCPKG_ROOT (or pass -VcpkgRoot) to a vcpkg checkout." }
    Exec "CMake configure" {
        cmake -S $Root -B $BuildDir -G "Visual Studio 17 2022" -A x64 `
            "-DCMAKE_TOOLCHAIN_FILE=$VcpkgRoot\scripts\buildsystems\vcpkg.cmake" `
            -DVCPKG_TARGET_TRIPLET=x64-windows-static `
            "-DBASTION_BUILD_NUMBER=$BuildNumber"
    }
}

if (Step "build") {
    Exec "CMake build" { cmake --build $BuildDir --config $Configuration --parallel }
}

if (Step "test") {
    Exec "Unit tests" { ctest --test-dir $BuildDir -C $Configuration --output-on-failure }
}

if (Step "driver") {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    $msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" | Select-Object -First 1
    if (-not $msbuild) { throw "MSBuild not found" }
    Exec "Kernel driver (WDK)" {
        & $msbuild (Join-Path $Root "src\driver\BastionDrv.vcxproj") /m /nologo /v:minimal `
            "/p:Configuration=$Configuration" /p:Platform=x64 "/p:BastionBuildNumber=$BuildNumber"
    }
}

if (Step "stage") {
    Write-Host "==> Staging" -ForegroundColor Cyan
    Remove-Item -Recurse -Force $Stage -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force "$Stage\bin", "$Stage\driver", "$Stage\symbols" | Out-Null
    foreach ($exe in "BastionAgent.exe", "bastionctl.exe", "BastionConsole.exe", "BastionAmsi.dll") {
        Copy-Item "$BuildDir\$Configuration\$exe" "$Stage\bin\"
        $pdb = [IO.Path]::ChangeExtension($exe, "pdb")
        if (Test-Path "$BuildDir\$Configuration\$pdb") { Copy-Item "$BuildDir\$Configuration\$pdb" "$Stage\symbols\" }
    }
    $driverOut = Join-Path $Out "driver\$Configuration"
    if ($SignedDriver) {
        Copy-Item $SignedDriver "$Stage\driver\BastionDrv.sys"
    } else {
        Copy-Item "$driverOut\BastionDrv.sys" "$Stage\driver\"
    }
    if (Test-Path "$driverOut\BastionDrv.pdb") { Copy-Item "$driverOut\BastionDrv.pdb" "$Stage\symbols\" }
    Copy-Item (Join-Path $Root "src\driver\BastionDrv.inf") "$Stage\driver\"
}

if (Step "sign") {
    if ($TestSign -and -not $CertThumbprint) {
        $subject = "CN=Bastion Endpoint Security Test Signing"
        $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $subject -and $_.HasPrivateKey } | Select-Object -First 1
        if (-not $cert) {
            Write-Host "Creating self-signed test certificate" -ForegroundColor Yellow
            $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation Cert:\CurrentUser\My `
                -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(5)
        }
        New-Item -ItemType Directory -Force $Dist | Out-Null
        Export-Certificate -Cert $cert -FilePath (Join-Path $Dist "BastionTestSigning.cer") | Out-Null
        Copy-Item (Join-Path $Root "scripts\Enable-TestSigning.ps1") $Dist
        $CertThumbprint = $cert.Thumbprint
    }
    if ($CertThumbprint) {
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
            Sort-Object FullName -Descending | Select-Object -First 1
        if (-not $signtool) { throw "signtool.exe not found (Windows SDK)" }
        $files = @(Get-ChildItem "$Stage\bin\*.exe", "$Stage\bin\*.dll" | ForEach-Object FullName)
        # Never re-sign a Microsoft (attestation) signed driver: that would replace its signature.
        if (-not $SignedDriver) { $files = @("$Stage\driver\BastionDrv.sys") + $files }
        $tsArgs = if ($TimestampUrl) { @("/tr", $TimestampUrl, "/td", "sha256") } else { @() }
        Exec "Code signing" { & $signtool.FullName sign /fd sha256 /sha1 $CertThumbprint @tsArgs /d "Bastion Endpoint Security" $files }
    } else {
        Write-Host "==> Skipping code signing (no -TestSign / -CertThumbprint)" -ForegroundColor Yellow
    }
}

if (Step "msi") {
    New-Item -ItemType Directory -Force $Dist | Out-Null
    $rulesWxs = Join-Path $Out "Rules.wxs"
    Exec "Rules fragment" { python (Join-Path $Root "scripts\gen_rules_wxs.py") (Join-Path $Root "rules") $rulesWxs }
    $msi = Join-Path $Dist "BastionEndpointSecurity-$FileVersion-x64.msi"
    Exec "WiX build" {
        wix build (Join-Path $Root "installer\Product.wxs") $rulesWxs -arch x64 `
            -ext WixToolset.UI.wixext `
            -d "ProductVersion=$MsiVersion" `
            -d "BinDir=$Stage\bin" `
            -d "DriverDir=$Stage\driver" `
            -d "RulesDir=$(Join-Path $Root 'rules')" `
            -d "AssetsDir=$(Join-Path $Root 'assets')" `
            -d "InstallerDir=$(Join-Path $Root 'installer')" `
            -d "DocsDir=$Root" `
            -o $msi
    }
    if ($CertThumbprint) {
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
            Sort-Object FullName -Descending | Select-Object -First 1
        $tsArgs = if ($TimestampUrl) { @("/tr", $TimestampUrl, "/td", "sha256") } else { @() }
        Exec "MSI signing" { & $signtool.FullName sign /fd sha256 /sha1 $CertThumbprint @tsArgs /d "Bastion Endpoint Security" $msi }
    }
    Copy-Item "$Stage\symbols" (Join-Path $Dist "symbols") -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "MSI: $msi" -ForegroundColor Green
}
