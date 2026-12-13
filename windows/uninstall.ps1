[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$taskName = "CodexBrokerReaper-$userSid"
$installDir = Join-Path $env:LOCALAPPDATA 'codex-broker-reaper'
$scriptDst = Join-Path $installDir 'reap-codex-brokers.ps1'

$existing = $null
try {
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
} catch {
    # Ignore only a confirmed not-found error; abort on scheduler/permission failures.
    $cat = $_.CategoryInfo.Category
    if ($cat -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
        throw
    }
}

if ($existing) {
    try {
        Disable-ScheduledTask -TaskName $taskName -ErrorAction Stop | Out-Null
        Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
            throw
        }
    }
}

if (Test-Path -LiteralPath $scriptDst) {
    Remove-Item -LiteralPath $scriptDst -Force
}
if (Test-Path -LiteralPath $installDir) {
    $remaining = @(Get-ChildItem -LiteralPath $installDir -Force)
    if ($remaining.Count -eq 0) {
        Remove-Item -LiteralPath $installDir -Force
    }
}
Write-Output "Uninstalled scheduled task '$taskName'."
