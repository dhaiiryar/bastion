#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs or uninstalls Bastion and the bastiond SYSTEM Scheduled Task.
.PARAMETER BinDir
    Directory containing compiled Bastion binaries (defaults to target\release).
.PARAMETER ExtensionDir
    Directory containing built extension chrome/firefox dirs (defaults to extension\dist).
.PARAMETER Uninstall
    Verifies no Bastion locks are active, then stops and removes the scheduled task and binaries.
.PARAMETER DryRun
    Prints planned actions without modifying the system.
#>
[CmdletBinding()]
param(
    [string]$BinDir,
    [string]$ExtensionDir,
    [switch]$Uninstall,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent (Split-Path -Parent $ScriptDir)

if (-not $BinDir) {
    $BinDir = Join-Path $RepoRoot 'target\release'
}
if (-not $ExtensionDir) {
    $ExtensionDir = Join-Path $RepoRoot 'extension\dist'
}

$InstallDir = Join-Path $env:ProgramFiles 'Bastion'
$DataDir = Join-Path $env:ProgramData 'Bastion'
$InstalledExtensionDir = Join-Path $DataDir 'extension'
$LogDir = Join-Path $DataDir 'logs'
$TaskName = 'bastiond'

function Resolve-BastiondExe {
    if ($env:BASTIOND_BIN) {
        if (-not (Test-Path -Path $env:BASTIOND_BIN -PathType Leaf)) {
            throw "BASTIOND_BIN='$($env:BASTIOND_BIN)' does not exist."
        }
        return $env:BASTIOND_BIN
    }

    $installedExe = Join-Path $InstallDir 'bastiond.exe'
    if (Test-Path -Path $installedExe -PathType Leaf) {
        return $installedExe
    }

    $cmd = Get-Command 'bastiond.exe' -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    return $null
}

function Assert-NoActiveLocks {
    $bastiondExe = Resolve-BastiondExe
    if (-not $bastiondExe) {
        Write-Warning 'bastiond.exe binary not found; skipping lock check.'
        return
    }

    & $bastiondExe --check-locks
    if ($LASTEXITCODE -ne 0) {
        throw 'Active Bastion locks prevent uninstallation; unlock or wait for expiry before removing.'
    }
}

function Install-Bastion {
    $requiredBins = @('bastiond.exe', 'bastionctl.exe', 'bastion-nmh.exe')
    foreach ($bin in $requiredBins) {
        $src = Join-Path $BinDir $bin
        if (-not (Test-Path -Path $src -PathType Leaf)) {
            throw "Missing required binary: $src"
        }
    }

    foreach ($browser in @('chrome', 'firefox')) {
        $manifest = Join-Path (Join-Path $ExtensionDir $browser) 'manifest.json'
        if (-not (Test-Path -Path $manifest -PathType Leaf)) {
            throw "Missing built $browser extension manifest: $manifest"
        }
    }

    if ($DryRun) {
        Write-Host "[dry-run] Would create directories: $InstallDir, $DataDir, $LogDir, $InstalledExtensionDir"
        Write-Host "[dry-run] Would install $($requiredBins -join ', ') (and bastion-gui.exe if built) to $InstallDir"
        Write-Host "[dry-run] Would copy extension assets from $ExtensionDir to $InstalledExtensionDir"
        Write-Host "[dry-run] Would register and start SYSTEM Scheduled Task '$TaskName'"
        return
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    New-Item -ItemType Directory -Path $InstalledExtensionDir -Force | Out-Null

    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existingTask -and $existingTask.State -eq 'Running') {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    }
    Stop-Process -Name "bastiond" -Force -ErrorAction SilentlyContinue

    foreach ($bin in $requiredBins) {
        Copy-Item -Path (Join-Path $BinDir $bin) -Destination (Join-Path $InstallDir $bin) -Force
    }

    $guiSrc = Join-Path $BinDir 'bastion-gui.exe'
    if (Test-Path -Path $guiSrc -PathType Leaf) {
        Copy-Item -Path $guiSrc -Destination (Join-Path $InstallDir 'bastion-gui.exe') -Force
    } else {
        Write-Host "Optional binary bastion-gui.exe not found in $BinDir; skipping."
    }

    foreach ($browser in @('chrome', 'firefox')) {
        $browserDest = Join-Path $InstalledExtensionDir $browser
        if (Test-Path -Path $browserDest) {
            Remove-Item -Path $browserDest -Recurse -Force
        }
        Copy-Item -Path (Join-Path $ExtensionDir $browser) -Destination $browserDest -Recurse -Force
    }

    $bastiondExe = Join-Path $InstallDir 'bastiond.exe'
    $action = New-ScheduledTaskAction -Execute $bastiondExe
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Days 0) `
        -RestartCount 999 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -StartWhenAvailable

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Description "Bastion distraction-blocking daemon" `
        -Force | Out-Null

    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Bastion installed and SYSTEM Scheduled Task '$TaskName' started."
}

function Uninstall-Bastion {
    # Always refuse uninstallation while any Bastion lock is active.
    Assert-NoActiveLocks

    if ($DryRun) {
        Write-Host "[dry-run] Lock check passed."
        Write-Host "[dry-run] Would stop and unregister Scheduled Task '$TaskName' and stop any running bastiond process"
        Write-Host "[dry-run] Would remove Bastion binaries from $InstallDir"
        Write-Host "[dry-run] Would remove extension assets from $InstalledExtensionDir"
        return
    }

    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existingTask) {
        if ($existingTask.State -eq 'Running') {
            Stop-ScheduledTask -TaskName $TaskName
        }
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    Stop-Process -Name "bastiond" -Force -ErrorAction SilentlyContinue

    $bins = @('bastiond.exe', 'bastionctl.exe', 'bastion-nmh.exe', 'bastion-gui.exe')
    foreach ($bin in $bins) {
        $target = Join-Path $InstallDir $bin
        if (Test-Path -Path $target) {
            Remove-Item -Path $target -Force
        }
    }

    if (Test-Path -Path $InstalledExtensionDir) {
        Remove-Item -Path $InstalledExtensionDir -Recurse -Force
    }

    if ((Test-Path -Path $InstallDir) -and -not (Get-ChildItem -Path $InstallDir -Force | Select-Object -First 1)) {
        Remove-Item -Path $InstallDir -Force
    }

    Write-Host 'Bastion uninstalled successfully.'
}

if ($Uninstall) {
    Uninstall-Bastion
} else {
    Install-Bastion
}
