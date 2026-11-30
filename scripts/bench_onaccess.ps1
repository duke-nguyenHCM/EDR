<#
.SYNOPSIS
    Measures the overhead of on-access scanning on file opens (informational).

.DESCRIPTION
    Creates two sets of small script files and times opening and reading every file:
      * with on-access scanning off (baseline)
      * with on-access scanning on, first open of each file (cold: every file is scanned)
      * with on-access scanning on, second open (warm: answered from the verdict cache)
    On-write scanning is turned off while the files are created so that only
    the opens are measured. Restores both policy settings afterwards.

.EXAMPLE
    .\bench_onaccess.ps1 -Ctl "C:\Program Files\Bastion\bastionctl.exe" -Dir $env:TEMP\bastion-bench
#>
param(
    [Parameter(Mandatory = $true)][string]$Ctl,
    [string]$Dir = (Join-Path $env:TEMP "bastion-bench"),
    [int]$Count = 500
)

$ErrorActionPreference = "Stop"

function Set-Policy([string]$setting) {
    & $Ctl policy set $setting *> $null
    if ($LASTEXITCODE -ne 0) { throw "bastionctl policy set $setting failed" }
}

function Measure-Reads([string[]]$files) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    foreach ($f in $files) { [IO.File]::ReadAllBytes($f) | Out-Null }
    $sw.Stop()
    return $sw.Elapsed.TotalMilliseconds * 1000.0 / $files.Count   # microseconds per open+read
}

Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $Dir | Out-Null
Set-Policy "onWriteScan=false"
Set-Policy "onAccessScan=false"
try {
    $baseline = @(); $scanned = @()
    for ($i = 0; $i -lt $Count; $i++) {
        $a = Join-Path $Dir "base-$i.js"
        $b = Join-Path $Dir "scan-$i.js"
        [IO.File]::WriteAllText($a, "var bench$i = '" + ('a' * 2000) + "';")
        [IO.File]::WriteAllText($b, "var bench$i = '" + ('b' * 2000) + "';")
        $baseline += $a; $scanned += $b
    }
    # Warm the system file cache for both sets while scanning is off.
    Measure-Reads $baseline | Out-Null
    Measure-Reads $scanned | Out-Null

    $off = Measure-Reads $baseline
    Set-Policy "onAccessScan=true"
    $cold = Measure-Reads $scanned
    $warm = Measure-Reads $scanned

    Write-Host ("On-access overhead ({0} files of 2 KB, open + read):" -f $Count) -ForegroundColor Cyan
    Write-Host ("  scanning off           : {0,8:N1} us per file" -f $off)
    Write-Host ("  on, first open (scan)  : {0,8:N1} us per file  (+{1:N1} us)" -f $cold, ($cold - $off))
    Write-Host ("  on, repeat open (cache): {0,8:N1} us per file  (+{1:N1} us)" -f $warm, ($warm - $off))
} finally {
    Set-Policy "onAccessScan=true"
    Set-Policy "onWriteScan=true"
    Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
}
