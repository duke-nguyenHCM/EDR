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
      * telemetry: file, registry, LSASS access, remote thread, DNS and network
        events are recorded; behaviour and correlation rules fire and terminate
      * memory scanning, archive scanning and AMSI script blocking
      * exploit protection settings are applied, follow policy and reach new processes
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

    # ------------------------------------------------------------------ telemetry and behaviour
    Write-Host "==> Telemetry" -ForegroundColor Cyan
    # Child scripts run in their own PowerShell so a process the agent terminates is never this one.
    function Start-ChildScript([string]$name, [string]$body) {
        $file = Join-Path $WorkDir "$name.ps1"
        Set-Content -Path $file -Encoding ascii -Value $body
        $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$file`"" `
            -RedirectStandardOutput (Join-Path $LogDir "$name.out.txt") -RedirectStandardError (Join-Path $LogDir "$name.err.txt") `
            -NoNewWindow -PassThru
        $null = $p.Handle   # keep the handle so ExitCode stays available
        return $p
    }
    function Find-Telemetry([string]$category, [string]$text, [int]$seconds = 20) {
        $found = Wait-Until {
            $json = & $Ctl telemetry --category $category --search $text --limit 20 --json 2>$null | Out-String
            $json -match [regex]::Escape($text.Replace('\', '\\'))
        } $seconds
        if (-not $found) { Invoke-Ctl telemetry --category $category --limit 10 | Out-Null }
        return $found
    }
    Add-Type -Namespace BstSmoke -Name Proc -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr handle);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetProcessMitigationPolicy(IntPtr process, int policy, out uint flags, IntPtr size);
'@
    function Find-Threat([string]$pattern, [int]$seconds = 20) {
        return Wait-Until { (& $Ctl threats --status all --limit 100 2>&1 | Out-String) -match $pattern } $seconds
    }
    # File activity.
    $tf = Join-Path $WorkDir "telemetry-file.txt"
    Set-Content -Path $tf -Value "telemetry"
    Rename-Item $tf "telemetry-renamed.txt"
    Remove-Item (Join-Path $WorkDir "telemetry-renamed.txt")
    Check "telemetry: file created" (Find-Telemetry file_event "telemetry-file.txt")
    Check "telemetry: file renamed" (Find-Telemetry file_rename "telemetry-renamed.txt")
    Check "telemetry: file deleted" (Find-Telemetry file_delete "telemetry-renamed.txt")

    # Registry persistence location (value data outside user-writable folders: no rule fires).
    $run = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    Set-ItemProperty -Path $run -Name "BastionSmokeRun" -Value "C:\Program Files\BastionSmoke\tool.exe"
    Remove-ItemProperty -Path $run -Name "BastionSmokeRun"
    Check "telemetry: registry value set" (Find-Telemetry registry_set "BastionSmokeRun")
    Check "telemetry: registry value deleted" (Find-Telemetry registry_delete "BastionSmokeRun")

    # Handle to LSASS with PROCESS_VM_READ only (no credential-dumping rule matches 0x10).
    $lsass = (Get-Process lsass).Id
    $h = [BstSmoke.Proc]::OpenProcess(0x10, $false, $lsass)
    if ($h -ne [IntPtr]::Zero) { [BstSmoke.Proc]::CloseHandle($h) | Out-Null }
    Check "telemetry: LSASS access recorded" (Find-Telemetry process_access "lsass.exe") "OpenProcess handle $h"

    # Remote thread from PowerShell (a high rule): the injecting child is terminated.
    $inject = Start-ChildScript "inject" @'
Add-Type -Namespace BstInj -Name Native -MemberDefinition @"
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint a, bool i, int pid);
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr CreateRemoteThread(IntPtr p, IntPtr sa, UIntPtr ss, IntPtr start, IntPtr arg, uint f, IntPtr id);
[DllImport("kernel32.dll", CharSet = CharSet.Ansi)] public static extern IntPtr GetProcAddress(IntPtr m, string n);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr GetModuleHandleW(string n);
"@
$target = Start-Process ping.exe -ArgumentList "-n 30 127.0.0.1" -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 1
$h = [BstInj.Native]::OpenProcess(0x1F0FFF, $false, $target.Id)
$sleep = [BstInj.Native]::GetProcAddress([BstInj.Native]::GetModuleHandleW("kernel32.dll"), "Sleep")
$t = [BstInj.Native]::CreateRemoteThread($h, [IntPtr]::Zero, [UIntPtr]::Zero, $sleep, [IntPtr]::Zero, 0, [IntPtr]::Zero)
"thread $t"
Start-Sleep -Seconds 25
Stop-Process -Id $target.Id -ErrorAction SilentlyContinue
'@
    Check "telemetry: remote thread recorded" (Find-Telemetry create_remote_thread "ping.exe" 30)
    Check "behaviour: remote thread from PowerShell detected" (Find-Threat "Remote Thread Created by Script Host")
    $inject.WaitForExit(30000) | Out-Null
    Check "behaviour: injecting process terminated" ($inject.HasExited -and $inject.ExitCode -ne 0) "exit $($inject.ExitCode)"
    Get-Process ping -ErrorAction SilentlyContinue | Stop-Process -ErrorAction SilentlyContinue

    # Network and DNS (ETW).
    try { [Net.Dns]::GetHostAddresses("www.example.com") | Out-Null } catch {}
    try {
        $tcp = [Net.Sockets.TcpClient]::new()
        $tcp.Connect("www.example.com", 443)
        $tcp.Dispose()
    } catch { Write-Host "  connect failed: $_" }
    Check "telemetry: DNS query recorded" (Find-Telemetry dns_query "www.example.com" 30)
    Check "telemetry: network connection recorded" (Find-Telemetry network_connection ":443" 30)

    # Correlation: three discovery commands by one user within five minutes. The
    # command that completes the burst is blocked before it runs (Protect mode).
    $blockedStart = $false
    foreach ($c in @("whoami.exe /all", "cmdkey.exe /list", "net.exe group `"domain admins`" /domain")) {
        $exe, $rest = $c -split " ", 2
        try {
            $p = Start-Process $exe -ArgumentList $rest -WindowStyle Hidden -PassThru -ErrorAction Stop
            if (-not $p.WaitForExit(30000)) { $p | Stop-Process -ErrorAction SilentlyContinue }
        } catch {
            Write-Host "  $exe refused to start: $($_.Exception.Message)"
            $blockedStart = $true
        }
    }
    Check "correlation: discovery burst detected" (Find-Threat "Burst of Discovery Commands")
    Check "correlation: the command completing the burst is blocked" $blockedStart

    # ------------------------------------------------------------------ memory, archives, AMSI
    Write-Host "==> Memory, archive and script scanning" -ForegroundColor Cyan
    $holder = Start-ChildScript "memory-holder" @"
`$b = [Text.Encoding]::ASCII.GetBytes('BASTION-CI-' + 'CUSTOM-MARKER-93f1')
Start-Sleep -Seconds 60
`$b.Length
"@
    Start-Sleep -Seconds 4
    $mem = Invoke-Ctl scan memory $holder.Id
    Check "memory scan: marker found in process memory" ($mem -match "Ci_Custom_Marker")
    $holder.WaitForExit(15000) | Out-Null
    Check "memory scan: process terminated" ($holder.HasExited -and $holder.ExitCode -ne 0) "exit $($holder.ExitCode)"

    # Archive: EICAR inside a zip is found and the archive removed.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = Join-Path $WorkDir "archive-test.zip"
    Invoke-Ctl policy set onWriteScan=false | Out-Null
    try {
        $za = [IO.Compression.ZipFile]::Open($zip, "Create")
        $entry = $za.CreateEntry("docs/readme.com")
        $s = $entry.Open(); $s.Write($eicar, 0, $eicar.Length); $s.Dispose()
        $za.Dispose()
        Invoke-Ctl scan $zip --wait | Out-Null
        Check "archive scan: infected archive removed" (Wait-Until { -not (Test-Path $zip) } 15)
        Check "archive scan: threat names the member" (Find-Threat "readme\.com")
    } finally {
        Invoke-Ctl policy set onWriteScan=true | Out-Null
    }

    # AMSI: a script carrying the AMSI test marker is blocked by the provider.
    $amsi = Start-ChildScript "amsi-test" "Write-Output ('marker: ' + '$("BASTION-AMSI-" + "TEST-7F3A1C")')"
    $amsi.WaitForExit(30000) | Out-Null
    $amsiOut = Get-Content (Join-Path $LogDir "amsi-test.out.txt") -Raw -ErrorAction SilentlyContinue
    Check "AMSI: script blocked" ($amsi.HasExited -and "$amsiOut" -notmatch "marker:") "exit $($amsi.ExitCode) output '$amsiOut'"
    Check "AMSI: threat recorded" (Find-Threat "Bastion_Script_AMSI_Test")
    $clean = Start-ChildScript "amsi-clean" "Write-Output ('clean ' + (Get-Date).Year)"
    $clean.WaitForExit(30000) | Out-Null
    Check "AMSI: clean script runs" ($clean.ExitCode -eq 0)

    # ------------------------------------------------------------------ exploit protection
    Write-Host "==> Exploit protection" -ForegroundColor Cyan
    $ifeo = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    Check "exploit protection: applied to Office applications" `
        ($null -ne (Get-ItemProperty "$ifeo\winword.exe" -Name MitigationOptions -ErrorAction SilentlyContinue))
    Invoke-Ctl policy set "exploitProtectionApps=winword.exe,excel.exe,powerpnt.exe,outlook.exe,bst-ep-test.exe" | Out-Null
    Check "exploit protection: policy change applied" `
        (Wait-Until { $null -ne (Get-ItemProperty "$ifeo\bst-ep-test.exe" -Name MitigationOptions -ErrorAction SilentlyContinue) } 10)
    Check "exploit protection: removed applications reverted" `
        ($null -eq (Get-ItemProperty "$ifeo\wordpad.exe" -Name MitigationOptions -ErrorAction SilentlyContinue))
    $epExe = Join-Path $WorkDir "bst-ep-test.exe"
    Copy-Item "$env:SystemRoot\System32\ping.exe" $epExe
    $ep = Start-Process $epExe -ArgumentList "-n 6 127.0.0.1" -WindowStyle Hidden -PassThru
    Start-Sleep -Milliseconds 500
    [uint32]$flags = 0
    $ok = [BstSmoke.Proc]::GetProcessMitigationPolicy($ep.Handle, 10, [ref]$flags, [IntPtr]4)   # ProcessImageLoadPolicy
    Check "exploit protection: remote and low-label image loads blocked in the process" ($ok -and ($flags -band 3) -eq 3) "flags 0x$('{0:x}' -f $flags)"
    $ep.WaitForExit(15000) | Out-Null
    Invoke-Ctl mitigations status | Out-Null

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
    $ifeoRoot = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    Check "exploit protection settings reverted" `
        ($null -eq (Get-ItemProperty "$ifeoRoot\bst-ep-test.exe" -Name MitigationOptions -ErrorAction SilentlyContinue) -and
         $null -eq (Get-ItemProperty "$ifeoRoot\winword.exe" -Name MitigationOptions -ErrorAction SilentlyContinue))
    Check "AMSI provider unregistered" `
        (-not (Test-Path "HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{5B3E2A9C-7D41-4F2E-9C3A-6E8B1D0F4A27}"))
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
