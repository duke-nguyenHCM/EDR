<#
.SYNOPSIS
    End-to-end smoke test of the Bastion MSI on a disposable Windows machine (CI).

.DESCRIPTION
    Installs the MSI silently with a passphrase and verifies:
      * the agent service runs and answers on its control channel, with rules loaded
      * EPP: the EICAR test file is detected and deleted
      * EDR: the built-in test rule fires on a test process
      * custom YARA and Sigma rules can be imported and take effect
      * real-time scanning: infected files are deleted after they are written,
        cannot be read or loaded as a DLL, and unchanged files are not rescanned
      * tamper protection cannot be disabled without the passphrase
      * the console starts
      * uninstall is refused with a wrong passphrase and succeeds with the right one

    On machines without test signing (such as CI runners) the kernel driver cannot
    load, so this exercises the agent in degraded (ETW) mode. Kernel features
    (pre-execution blocking, self-protection) need a test-signing VM.

    Only run this on a throw-away machine: it installs and removes the product.
#>
param(
    [Parameter(Mandatory = $true)][string]$Msi,
    [string]$LogDir = "out\smoke"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $LogDir | Out-Null
$LogDir = (Resolve-Path $LogDir).Path
$Msi = (Resolve-Path $Msi).Path
$Passphrase = "Ci-Smoke-Passphrase-1"
$InstallDir = Join-Path $env:ProgramFiles "Bastion"
$Ctl = Join-Path $InstallDir "bastionctl.exe"
$DataDir = Join-Path $env:ProgramData "Bastion"
$WorkDir = Join-Path $env:TEMP "bastion-smoke"
New-Item -ItemType Directory -Force $WorkDir | Out-Null
$script:failures = 0

function Check([string]$name, [bool]$ok, [string]$detail = "") {
    if ($ok) {
        Write-Host "PASS  $name" -ForegroundColor Green
    } else {
        Write-Host "FAIL  $name $detail" -ForegroundColor Red
        $script:failures++
    }
}

function Invoke-Msi([string]$arguments, [string]$log) {
    $p = Start-Process msiexec.exe -ArgumentList "$arguments /qn /norestart /l*v `"$LogDir\$log`"" -Wait -PassThru
    return $p.ExitCode
}

function Invoke-Ctl {
    $ErrorActionPreference = "Continue"   # bastionctl reports errors on stderr
    $out = & $Ctl @args 2>&1 | Out-String
    $script:lastExit = $LASTEXITCODE
    Write-Host $out
    return $out
}

function Wait-Until([scriptblock]$condition, [int]$seconds) {
    $ErrorActionPreference = "Continue"
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $condition) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

# Tamper alerts recorded so far (alerts.jsonl), printed with their details.
function Get-TamperAlerts {
    $file = Join-Path $DataDir "Logs\alerts.jsonl"
    if (-not (Test-Path $file)) { return @() }
    $lines = @(Get-Content $file | Where-Object { $_ -match '"engine":"tamper"' })
    foreach ($l in $lines) { Write-Host "  tamper alert: $l" -ForegroundColor Yellow }
    return $lines
}

# Counters of the kernel's on-access scanning, from `bastionctl status`.
function Get-ScanCounters {
    $out = & $Ctl status 2>&1 | Out-String
    $m = [regex]::Match($out, "File scans\s*:\s*(\d+) on access, (\d+) cache hits")
    if (-not $m.Success) { return [pscustomobject]@{ Scans = -1; Hits = -1 } }
    return [pscustomobject]@{ Scans = [long]$m.Groups[1].Value; Hits = [long]$m.Groups[2].Value }
}

function Save-Logs {
    if (Test-Path "$DataDir\Logs") { Copy-Item "$DataDir\Logs\*" $LogDir -Force -ErrorAction SilentlyContinue }
}

try {
    # ------------------------------------------------------------------ install
    Write-Host "==> Installing $Msi" -ForegroundColor Cyan
    $code = Invoke-Msi "/i `"$Msi`" AGENT_PASSPHRASE=$Passphrase" "install.log"
    Check "MSI install (exit $code)" ($code -eq 0 -or $code -eq 3010)
    if ($code -ne 0 -and $code -ne 3010) { throw "installation failed" }

    $running = Wait-Until { (Get-Service BastionAgent -ErrorAction SilentlyContinue).Status -eq "Running" } 60
    Check "agent service running" $running
    $answering = Wait-Until { & $Ctl status *> $null; $LASTEXITCODE -eq 0 } 60
    Check "agent answers on the control channel" $answering
    if (-not $answering) { throw "agent unreachable" }

    # ------------------------------------------------------------------ status
    $status = Invoke-Ctl status
    $rules = [regex]::Match($status, "Rules\s*:\s*(\d+) Sigma \(of (\d+)\), (\d+) YARA")
    Check "Sigma rules loaded" ($rules.Success -and [int]$rules.Groups[1].Value -ge 39) $rules.Value
    Check "YARA rules loaded" ($rules.Success -and [int]$rules.Groups[3].Value -ge 10) $rules.Value
    Check "passphrase set by the installer" ($status -match "passphrase set")
    Invoke-Ctl driver status | Out-Null   # informational: the driver needs test signing
    Invoke-Ctl rules list | Out-File "$LogDir\rules.txt"

    # ------------------------------------------------------------------ EPP
    Write-Host "==> EPP: EICAR" -ForegroundColor Cyan
    Invoke-Ctl test epp | Out-Null
    $eicarFile = Join-Path ([IO.Path]::GetTempPath()) "bastion-eicar-test.com"
    Check "EICAR file deleted" (-not (Test-Path $eicarFile))
    $threats = Invoke-Ctl threats
    Check "EICAR threat recorded" ($threats -match "Bastion_Test_EICAR")

    # ------------------------------------------------------------------ EDR
    Write-Host "==> EDR: built-in test rule" -ForegroundColor Cyan
    Invoke-Ctl test edr | Out-Null
    $edr = Wait-Until { (& $Ctl threats 2>&1 | Out-String) -match "Bastion EDR Test Command" } 20
    Check "EDR test rule detection" $edr

    # ------------------------------------------------------------------ custom rules
    Write-Host "==> Custom rules" -ForegroundColor Cyan
    $marker = "BASTION-CI-" + "CUSTOM-MARKER-93f1"   # split so this script never matches the rule
    $yar = Join-Path $WorkDir "ci_custom.yar"
    Set-Content -Path $yar -Encoding ascii -Value @"
rule Ci_Custom_Marker
{
    meta:
        description = "CI custom rule"
        severity = "medium"
    strings:
        `$m = "$marker"
    condition:
        `$m
}
"@
    Invoke-Ctl rules import $yar | Out-Null
    Check "import custom YARA rule" ($script:lastExit -eq 0)
    $sample = Join-Path $WorkDir "ci-sample.txt"
    Set-Content -Path $sample -Encoding ascii -Value "header $marker trailer"
    Invoke-Ctl scan $sample --wait | Out-Null
    Check "custom YARA rule detects and deletes" (-not (Test-Path $sample))

    $sigmaMarker = "BASTION-CI-" + "SIGMA-5d2e"
    $yml = Join-Path $WorkDir "ci_custom_sigma.yml"
    Set-Content -Path $yml -Encoding ascii -Value @"
title: CI Custom Sigma Rule
id: 7d0c1f6e-5b0a-4f7e-9a31-2c4b8e6d1a55
status: test
description: Smoke-test rule.
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: '$sigmaMarker'
  condition: selection
level: medium
"@
    Invoke-Ctl rules import $yml | Out-Null
    Check "import custom Sigma rule" ($script:lastExit -eq 0)
    $p = Start-Process cmd.exe -ArgumentList "/c echo $sigmaMarker & ping -n 4 127.0.0.1 >nul" -WindowStyle Hidden -PassThru
    $null = $p.Handle   # keep the handle open so ExitCode is available later
    $sigma = Wait-Until { (& $Ctl threats 2>&1 | Out-String) -match "CI Custom Sigma Rule" } 20
    Check "custom Sigma rule detection" $sigma
    $p.WaitForExit(10000) | Out-Null
    Check "medium-level rule only alerts (process not killed)" ($p.HasExited -and $p.ExitCode -eq 0) "exit $($p.ExitCode)"

    # ------------------------------------------------------------------ real-time scanning
    Write-Host "==> Real-time scanning" -ForegroundColor Cyan
    # EICAR test file, built from hex so this script is never detected itself.
    $eicarHex = "58354F2150254041505B345C505A58353428505E2937434329377D2445494341522D5354414E44" +
                "4152442D414E544956495255532D544553542D46494C452124482B482A"
    $eicar = [byte[]]::new($eicarHex.Length / 2)
    for ($i = 0; $i -lt $eicar.Length; $i++) { $eicar[$i] = [Convert]::ToByte($eicarHex.Substring($i * 2, 2), 16) }

    # On-write: a file is scanned and deleted as soon as it is closed.
    $onWrite = Join-Path $WorkDir "onwrite-test.com"
    [IO.File]::WriteAllBytes($onWrite, $eicar)
    Check "on-write: infected file deleted after it is written" (Wait-Until { -not (Test-Path $onWrite) } 15)
    Check "on-write: threat recorded" (Wait-Until { (& $Ctl threats 2>&1 | Out-String) -match "onwrite-test\.com" } 10)

    # On-access: with on-write scanning off, the file survives until it is opened.
    Invoke-Ctl policy set onWriteScan=false | Out-Null
    try {
        $onAccess = Join-Path $WorkDir "onaccess-test.com"
        [IO.File]::WriteAllBytes($onAccess, $eicar)
        $readBlocked = $false
        try {
            [IO.File]::ReadAllBytes($onAccess) | Out-Null
        } catch {
            $readBlocked = $true
            Write-Host "  read refused as expected: $($_.Exception.InnerException.Message)"
        }
        Check "on-access: reading an infected file fails" $readBlocked
        Check "on-access: infected file deleted" (Wait-Until { -not (Test-Path $onAccess) } 15)

        # DLL load: a copy of a system DLL carrying the custom YARA marker.
        Add-Type -Namespace BstSmoke -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);
[DllImport("kernel32.dll")]
public static extern bool FreeLibrary(IntPtr module);
'@
        $dll = Join-Path $WorkDir "ci-marked.dll"
        $dllBytes = [IO.File]::ReadAllBytes("$env:SystemRoot\System32\version.dll")
        [IO.File]::WriteAllBytes($dll, [byte[]]($dllBytes + [Text.Encoding]::ASCII.GetBytes($marker)))
        $module = [BstSmoke.Native]::LoadLibraryExW($dll, [IntPtr]::Zero, 0)
        $loadError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($module -ne [IntPtr]::Zero) { [BstSmoke.Native]::FreeLibrary($module) | Out-Null }
        Check "on-access: loading an infected DLL fails" ($module -eq [IntPtr]::Zero) "LoadLibrary error $loadError"
        Check "on-access: infected DLL deleted" (Wait-Until { -not (Test-Path $dll) } 15)

        # Verdict cache: an unchanged file is scanned once, then answered from the cache.
        $clean = Join-Path $WorkDir "ci-clean.js"
        Set-Content -Path $clean -Encoding ascii -Value "var bastionSmoke = 1;"
        [IO.File]::ReadAllBytes($clean) | Out-Null
        $before = Get-ScanCounters
        for ($i = 0; $i -lt 200; $i++) { [IO.File]::ReadAllBytes($clean) | Out-Null }
        $after = Get-ScanCounters
        $hits = $after.Hits - $before.Hits
        $scans = $after.Scans - $before.Scans
        # Other processes on the machine open files too, so the scan count is a bound, not an exact value.
        Check "verdict cache: repeated opens are answered from the cache" ($before.Hits -ge 0 -and $hits -ge 190 -and $scans -lt 100) "cache hits +$hits, scans +$scans"

        & (Join-Path $PSScriptRoot "bench_onaccess.ps1") -Ctl $Ctl -Dir (Join-Path $WorkDir "bench")
    } finally {
        Invoke-Ctl policy set onWriteScan=true | Out-Null
    }

    # ------------------------------------------------------------------ tamper protection
    Invoke-Ctl tamper off --passphrase wrong-passphrase | Out-Null
    Check "tamper protection needs the passphrase" ($script:lastExit -ne 0)
    $policy = Invoke-Ctl policy get
    Check "tamper protection still on" ($policy -match '"tamperProtection":\s*true')

    # Normal administration (install, CLI, rule import, scans) must not look like tampering.
    $tamper = @(Get-TamperAlerts)
    Check "no tamper alerts during normal operation" ($tamper.Count -eq 0) "$($tamper.Count) alert(s)"

    # ------------------------------------------------------------------ console
    try {
        $console = Start-Process (Join-Path $InstallDir "BastionConsole.exe") -PassThru
        $null = $console.Handle
        Start-Sleep -Seconds 8
        Check "console starts and keeps running" (-not $console.HasExited) "exit $($console.ExitCode)"
        try {
            Add-Type -AssemblyName System.Windows.Forms, System.Drawing
            $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
            $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
            $g = [System.Drawing.Graphics]::FromImage($bmp)
            $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
            $bmp.Save((Join-Path $LogDir "console.png"), [System.Drawing.Imaging.ImageFormat]::Png)
            $g.Dispose(); $bmp.Dispose()
        } catch {
            Write-Host "screenshot not available: $_"
        }
        if (-not $console.HasExited) { Stop-Process -Id $console.Id -Force }
    } catch {
        Check "console starts" $false "$_"
    }
    if (Test-Path "$env:TEMP\BastionConsole.log") { Copy-Item "$env:TEMP\BastionConsole.log" $LogDir }

    Save-Logs

    # ------------------------------------------------------------------ uninstall
    Write-Host "==> Uninstall with a wrong passphrase" -ForegroundColor Cyan
    $code = Invoke-Msi "/x `"$Msi`" UNINSTALL_PASSPHRASE=wrong-passphrase" "uninstall-wrong.log"
    Check "uninstall refused with a wrong passphrase (exit $code)" ($code -ne 0 -and $code -ne 3010)
    Check "product still installed" (Test-Path (Join-Path $InstallDir "BastionAgent.exe"))
    $alive = Wait-Until { (Get-Service BastionAgent -ErrorAction SilentlyContinue).Status -eq "Running" } 30
    Check "agent running after the refused uninstall" $alive
    Write-Host "Tamper alerts so far (a refused uninstall is expected to raise some):"
    $tamperBefore = @(Get-TamperAlerts).Count
    Start-Sleep -Seconds 3   # past the driver's per-process tamper report interval

    Write-Host "==> Uninstall" -ForegroundColor Cyan
    $code = Invoke-Msi "/x `"$Msi`" UNINSTALL_PASSPHRASE=$Passphrase" "uninstall.log"
    Check "MSI uninstall (exit $code)" ($code -eq 0 -or $code -eq 3010)
    Check "agent service removed" ($null -eq (Get-Service BastionAgent -ErrorAction SilentlyContinue))
    & sc.exe query BastionDrv *> $null
    Check "driver service removed" ($LASTEXITCODE -eq 1060) "sc query exit $LASTEXITCODE"
    Check "program files removed" (-not (Test-Path (Join-Path $InstallDir "BastionAgent.exe")))
    Write-Host "Tamper alerts after uninstall:"
    $tamperAfter = @(Get-TamperAlerts).Count
    Check "a legitimate uninstall raises no tamper alerts" ($tamperAfter -eq $tamperBefore) "$($tamperAfter - $tamperBefore) new"
} catch {
    Write-Host "FAIL  $_" -ForegroundColor Red
    $script:failures++
} finally {
    Save-Logs
    if (Test-Path "$LogDir\agent.log") {
        Write-Host "==> agent.log (tail)" -ForegroundColor Cyan
        Get-Content "$LogDir\agent.log" -Tail 80 | ForEach-Object { Write-Host "  $_" }
    }
}

if ($script:failures -gt 0) {
    Write-Host "$($script:failures) check(s) failed; logs in $LogDir" -ForegroundColor Red
    exit 1
}
Write-Host "All smoke tests passed." -ForegroundColor Green
exit 0   # do not leak the exit code of the last native command
