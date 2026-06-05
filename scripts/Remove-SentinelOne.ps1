#Requires -Version 5.1
<#
.SYNOPSIS
    Removes the SentinelOne EDR agent from a Windows endpoint so a new EDR
    product can be installed.

.DESCRIPTION
    Detects an installed SentinelOne agent, reports its version, service and
    anti-tamper state, then attempts a clean, supported uninstall. After a
    successful (or partially successful) uninstall it sweeps for leftover
    services, drivers, files and registry keys and verifies the endpoint is
    clean.

    SUPPORTED REMOVAL PATHS (in order of preference):
      1. Passphrase uninstall  - the per-agent passphrase from the SentinelOne
         management console disables anti-tamper and allows uninstall. This is
         the ONLY supported way to remove a tamper-protected agent locally.
      2. Unprotected uninstall - if anti-tamper happens to be disabled on the
         endpoint, the unified installer / MSI uninstall runs without a
         passphrase.

    IMPORTANT - ANTI-TAMPER REALITY:
      SentinelOne anti-tamper is designed to prevent local removal even by a
      local administrator. If anti-tamper is ON and you do not supply a valid
      passphrase, this script CANNOT and WILL NOT force the agent off. It will
      report exit code 20 (passphrase required) so your RMM can flag the
      endpoint for follow-up. See README.md for how to obtain a passphrase or
      a console-pushed uninstall when you no longer have the old console.

    This tool performs only documented, supported actions. It does not attempt
    to defeat, disable, or evade SentinelOne's tamper protection.

.PARAMETER Passphrase
    The per-agent removal passphrase from the SentinelOne console. Required to
    uninstall a tamper-protected agent. May also be supplied via the
    S1_PASSPHRASE environment variable (preferred for RMM so it is not logged
    on the command line).

.PARAMETER CleanupRemnants
    After an uninstall attempt, remove leftover SentinelOne services, drivers,
    files and registry keys. Only remnant artifacts are touched; this never
    runs against a live, protected agent.

.PARAMETER DetectOnly
    Report detection/status only. Make no changes. Useful as an RMM inventory
    / pre-flight check.

.PARAMETER InstallerPath
    Optional path to the matching SentinelOneInstaller_windows_64bit*.exe used
    for the `-c` (clean/uninstall) command. If omitted, the script uses
    SentinelCtl.exe + msiexec, which is sufficient on most builds.

.PARAMETER LogPath
    Log file path. Defaults to
    %ProgramData%\Knowlogix\EDR_Rip\Remove-SentinelOne_<timestamp>.log

.EXAMPLE
    .\Remove-SentinelOne.ps1 -DetectOnly
    Inventory / pre-flight only.

.EXAMPLE
    .\Remove-SentinelOne.ps1 -Passphrase 'xxxxxxxxxxxxxxxx' -CleanupRemnants
    Full supported uninstall using a console passphrase, then sweep remnants.

.NOTES
    Run as SYSTEM or an elevated administrator (e.g. via RMM).
    Exit codes:
        0  - SentinelOne not present, or fully removed.
        10 - Removed, REBOOT REQUIRED to finish.
        20 - Blocked: anti-tamper ON and no valid passphrase supplied.
        30 - Uninstall attempted but failed (see log).
        40 - Uninstall ran but remnants remain (see log).
        5  - Cannot run (not Windows / not elevated / bad input).
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Passphrase = $env:S1_PASSPHRASE,
    [switch]$CleanupRemnants,
    [switch]$DetectOnly,
    [string]$InstallerPath,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
$Script:ProductNameLike = 'Sentinel*'
$Script:ServiceNames = @(
    'SentinelAgent',
    'SentinelHelperService',
    'SentinelStaticEngine',
    'LogProcessorService',
    'SentinelMemoryScanner'
)
$Script:DriverNames = @(
    'SentinelMonitor',
    'SentinelDeviceControl',
    'sentinel'
)
$Script:FileRoots = @(
    (Join-Path $env:ProgramFiles 'SentinelOne'),
    (Join-Path ${env:ProgramFiles(x86)} 'SentinelOne'),
    (Join-Path $env:ProgramData 'Sentinel')
)
$Script:RegistryKeys = @(
    'HKLM:\SOFTWARE\SentinelOne',
    'HKLM:\SOFTWARE\WOW6432Node\SentinelOne',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SentinelMonitor',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SentinelAgent'
)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
function Initialize-Log {
    if (-not $LogPath) {
        $dir = Join-Path $env:ProgramData 'Knowlogix\EDR_Rip'
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $script:LogPath = Join-Path $dir "Remove-SentinelOne_$stamp.log"
    }
}

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK', 'STEP')][string]$Level = 'INFO'
    )
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts] [$Level] $Message"
    switch ($Level) {
        'ERROR' { Write-Host $line -ForegroundColor Red }
        'WARN'  { Write-Host $line -ForegroundColor Yellow }
        'OK'    { Write-Host $line -ForegroundColor Green }
        'STEP'  { Write-Host $line -ForegroundColor Cyan }
        default { Write-Host $line }
    }
    try { Add-Content -Path $script:LogPath -Value $line -ErrorAction SilentlyContinue } catch {}
}

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
function Test-Prerequisites {
    if ($env:OS -ne 'Windows_NT') {
        Write-Log 'This tool only runs on Windows.' 'ERROR'
        return $false
    }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Log 'Must run elevated (administrator or SYSTEM).' 'ERROR'
        return $false
    }
    return $true
}

# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------
function Get-S1Installation {
    # Uninstall registry entries (both native and WOW6432Node)
    $uninstallRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $entry = $null
    foreach ($root in $uninstallRoots) {
        $entry = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like 'Sentinel*' } |
            Select-Object -First 1
        if ($entry) { break }
    }

    # Locate SentinelCtl.exe (path embeds the agent version)
    $ctl = $null
    foreach ($root in $Script:FileRoots) {
        if ($root -and (Test-Path $root)) {
            $found = Get-ChildItem -Path $root -Recurse -Filter 'SentinelCtl.exe' -ErrorAction SilentlyContinue |
                Select-Object -First 1
            if ($found) { $ctl = $found.FullName; break }
        }
    }

    $svc = Get-Service -Name $Script:ServiceNames -ErrorAction SilentlyContinue

    $installed = [bool]($entry -or $ctl -or $svc)

    [pscustomobject]@{
        Installed     = $installed
        DisplayName   = if ($entry) { $entry.DisplayName } else { $null }
        Version       = if ($entry) { $entry.DisplayVersion } else { $null }
        ProductCode   = if ($entry -and $entry.PSChildName -match '^{.*}$') { $entry.PSChildName } else { $null }
        UninstallStr  = if ($entry) { $entry.UninstallString } else { $null }
        SentinelCtl   = $ctl
        Services      = @($svc | Select-Object -ExpandProperty Name -ErrorAction SilentlyContinue)
    }
}

function Get-TamperState {
    param([string]$SentinelCtl)
    # Returns: 'On', 'Off', or 'Unknown'
    if (-not $SentinelCtl -or -not (Test-Path $SentinelCtl)) { return 'Unknown' }
    try {
        $out = & $SentinelCtl status 2>&1 | Out-String
        Write-Log "SentinelCtl status:`n$out"
        if ($out -match '(?im)tamper.*(enabled|on|protected|active)') { return 'On' }
        if ($out -match '(?im)tamper.*(disabled|off|unprotected)')    { return 'Off' }
        # Some builds expose a dedicated query
        $q = & $SentinelCtl is_tamper_protected 2>&1 | Out-String
        if ($q -match '(?i)true|1|enabled')  { return 'On' }
        if ($q -match '(?i)false|0|disabled') { return 'Off' }
    }
    catch {
        Write-Log "Could not query tamper state: $($_.Exception.Message)" 'WARN'
    }
    return 'Unknown'
}

# ---------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------
function Invoke-Process {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments,
        [int]$TimeoutSec = 1800
    )
    # Sanitised view of args for the log (mask anything passphrase-like)
    $shown = ($Arguments | ForEach-Object {
        if ($_ -eq $Passphrase -and $Passphrase) { '***PASSPHRASE***' } else { $_ }
    }) -join ' '
    Write-Log "Run: `"$FilePath`" $shown"

    $p = Start-Process -FilePath $FilePath -ArgumentList $Arguments -PassThru -Wait -NoNewWindow `
        -ErrorAction Stop
    Write-Log "Exit code: $($p.ExitCode)"
    return $p.ExitCode
}

function Invoke-S1Uninstall {
    param([pscustomobject]$Install, [string]$TamperState)

    $havePass = [bool]$Passphrase

    if ($TamperState -eq 'On' -and -not $havePass) {
        Write-Log 'Anti-tamper is ENABLED and no passphrase was supplied.' 'ERROR'
        Write-Log 'Supported local uninstall is not possible without the per-agent passphrase.' 'ERROR'
        Write-Log 'Obtain the passphrase (or a console-pushed uninstall) - see README.md.' 'ERROR'
        return 'PassphraseRequired'
    }

    # Step 1: if we have a passphrase, disable anti-tamper first (supported).
    if ($havePass -and $Install.SentinelCtl) {
        Write-Log 'Disabling anti-tamper using supplied passphrase...' 'STEP'
        try {
            $rc = Invoke-Process -FilePath $Install.SentinelCtl -Arguments @('unprotect', '-k', $Passphrase)
            if ($rc -ne 0) {
                Write-Log "unprotect returned $rc - passphrase may be invalid for this agent." 'WARN'
            } else {
                Write-Log 'Anti-tamper disabled.' 'OK'
            }
        }
        catch { Write-Log "unprotect failed: $($_.Exception.Message)" 'WARN' }
    }

    # Step 2a: unified installer with -c (clean) if provided.
    if ($InstallerPath -and (Test-Path $InstallerPath)) {
        Write-Log 'Uninstalling via SentinelOneInstaller -c ...' 'STEP'
        $instArgs = @('-c')
        if ($havePass) { $instArgs += @('-k', $Passphrase) }
        try {
            $rc = Invoke-Process -FilePath $InstallerPath -Arguments $instArgs
            if ($rc -in 0, 3010) { return ($(if ($rc -eq 3010) { 'RebootRequired' } else { 'Removed' })) }
            Write-Log "Installer cleaner returned $rc; falling through to msiexec." 'WARN'
        }
        catch { Write-Log "Installer cleaner failed: $($_.Exception.Message)" 'WARN' }
    }

    # Step 2b: SentinelCtl-driven uninstall (newer agents expose this).
    if ($Install.SentinelCtl) {
        foreach ($verb in @('uninstall')) {
            try {
                $a = @($verb)
                if ($havePass) { $a += @('-k', $Passphrase) }
                Write-Log "Trying SentinelCtl $verb ..." 'STEP'
                $rc = Invoke-Process -FilePath $Install.SentinelCtl -Arguments $a
                if ($rc -in 0, 3010) { return ($(if ($rc -eq 3010) { 'RebootRequired' } else { 'Removed' })) }
            }
            catch { Write-Log "SentinelCtl $verb not available: $($_.Exception.Message)" 'WARN' }
        }
    }

    # Step 2c: MSI uninstall by product code.
    if ($Install.ProductCode) {
        Write-Log "Uninstalling via msiexec $($Install.ProductCode) ..." 'STEP'
        $a = @('/x', $Install.ProductCode, '/qn', '/norestart', 'REBOOT=ReallySuppress')
        try {
            $rc = Invoke-Process -FilePath 'msiexec.exe' -Arguments $a
            switch ($rc) {
                0     { return 'Removed' }
                3010  { return 'RebootRequired' }
                1605  { return 'Removed' }   # already uninstalled
                default { Write-Log "msiexec returned $rc." 'WARN' }
            }
        }
        catch { Write-Log "msiexec failed: $($_.Exception.Message)" 'WARN' }
    }

    return 'Failed'
}

# ---------------------------------------------------------------------------
# Remnant cleanup (only leftover artifacts, never a live protected agent)
# ---------------------------------------------------------------------------
function Remove-S1Remnants {
    Write-Log 'Sweeping for leftover SentinelOne artifacts...' 'STEP'

    foreach ($name in ($Script:ServiceNames + $Script:DriverNames)) {
        $s = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($s) {
            if ($PSCmdlet.ShouldProcess($name, 'Stop & delete service/driver')) {
                try { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue } catch {}
                & sc.exe delete $name | Out-Null
                Write-Log "Deleted service/driver: $name"
            }
        }
    }

    foreach ($root in $Script:FileRoots) {
        if ($root -and (Test-Path $root)) {
            if ($PSCmdlet.ShouldProcess($root, 'Remove directory')) {
                try {
                    Remove-Item -Path $root -Recurse -Force -ErrorAction Stop
                    Write-Log "Removed: $root"
                }
                catch { Write-Log "Could not remove $root - $($_.Exception.Message)" 'WARN' }
            }
        }
    }

    foreach ($key in $Script:RegistryKeys) {
        if (Test-Path $key) {
            if ($PSCmdlet.ShouldProcess($key, 'Remove registry key')) {
                try {
                    Remove-Item -Path $key -Recurse -Force -ErrorAction Stop
                    Write-Log "Removed registry key: $key"
                }
                catch { Write-Log "Could not remove $key - $($_.Exception.Message)" 'WARN' }
            }
        }
    }
}

function Test-RebootPending {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    )
    if (Test-Path $keys[0]) { return $true }
    $sm = Get-ItemProperty -Path $keys[1] -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
    return [bool]$sm
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
Initialize-Log
Write-Log '=== EDR_Rip : SentinelOne removal ===' 'STEP'
Write-Log "Host: $env:COMPUTERNAME  User: $env:USERNAME  Log: $script:LogPath"

if (-not (Test-Prerequisites)) { exit 5 }

$install = Get-S1Installation
if (-not $install.Installed) {
    Write-Log 'SentinelOne is not installed. Nothing to do.' 'OK'
    exit 0
}

$ctlText = if ($install.SentinelCtl) { $install.SentinelCtl } else { '(not found)' }
$svcText = if ($install.Services -and $install.Services.Count) { $install.Services -join ', ' } else { '(none)' }
Write-Log ("Detected: {0}  Version: {1}" -f $install.DisplayName, $install.Version) 'INFO'
Write-Log ("SentinelCtl: {0}" -f $ctlText)
Write-Log ("Services: {0}" -f $svcText)

$tamper = Get-TamperState -SentinelCtl $install.SentinelCtl
Write-Log "Anti-tamper state: $tamper" $(if ($tamper -eq 'On') { 'WARN' } else { 'INFO' })

if ($DetectOnly) {
    Write-Log 'DetectOnly specified - no changes made.' 'OK'
    if ($tamper -eq 'On' -and -not $Passphrase) {
        Write-Log 'NOTE: Removal will require the per-agent passphrase (anti-tamper ON).' 'WARN'
        exit 20
    }
    exit 0
}

$result = Invoke-S1Uninstall -Install $install -TamperState $tamper

switch ($result) {
    'PassphraseRequired' {
        Write-Log 'RESULT: Blocked - passphrase required. Endpoint left unchanged.' 'ERROR'
        exit 20
    }
    'Failed' {
        Write-Log 'RESULT: Uninstall failed. See log for details.' 'ERROR'
        exit 30
    }
}

# Post-uninstall cleanup + verification
if ($CleanupRemnants) {
    Remove-S1Remnants
}

Start-Sleep -Seconds 3
$post = Get-S1Installation
$rebootNeeded = ($result -eq 'RebootRequired') -or (Test-RebootPending)

if ($post.Installed -and -not $rebootNeeded) {
    Write-Log 'RESULT: Uninstall ran but SentinelOne artifacts remain.' 'ERROR'
    Write-Log 'Re-run with -CleanupRemnants, or a reboot may be required.' 'WARN'
    exit 40
}

if ($rebootNeeded) {
    Write-Log 'RESULT: SentinelOne removed. REBOOT REQUIRED to finish cleanup.' 'OK'
    exit 10
}

Write-Log 'RESULT: SentinelOne fully removed. Endpoint ready for the new EDR.' 'OK'
exit 0
