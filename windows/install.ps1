<#
.SYNOPSIS
    Draft per-user Windows Task Scheduler installer for codex-broker-reaper (report-only).
    Compatible with Windows PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$installDir = Join-Path $env:LOCALAPPDATA 'codex-broker-reaper'
$scriptDst = Join-Path $installDir 'reap-codex-brokers.ps1'
$logPath = Join-Path $installDir 'reaper.log'

$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$taskName = "CodexBrokerReaper-$userSid"

New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Copy-Item -LiteralPath (Join-Path $repoRoot 'windows\reap-codex-brokers.ps1') -Destination $scriptDst -Force

$pwshCmd = Get-Command pwsh -ErrorAction SilentlyContinue
if ($pwshCmd) {
    $pwsh = $pwshCmd.Source
} else {
    $pwsh = (Get-Command powershell -ErrorAction Stop).Source
}

Write-Output "Running validation before registering per-user scheduled task:"
& $pwsh -NoProfile -ExecutionPolicy Bypass -File $scriptDst -DryRun
if ($LASTEXITCODE -ne 0) {
    throw "Validation failed with exit code $LASTEXITCODE."
}

$action = New-ScheduledTaskAction -Execute $pwsh -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$scriptDst`" -LogPath `"$logPath`""
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 30)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Write-Output "Installed per-user report-only scheduled task '$taskName'. Logs: $logPath"
