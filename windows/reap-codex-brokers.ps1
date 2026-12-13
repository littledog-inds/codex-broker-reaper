<#
.SYNOPSIS
    Windows report-only detector for detached openai-codex app-server-broker.mjs candidates.

.DESCRIPTION
    Finds detached node.exe processes owned by the current user running
    openai-codex app-server-broker.mjs serve older than -MinAgeSeconds (default: 14400 = 4h)
    whose parent process has exited and whose whole process tree is idle.

    Status: REPORT-ONLY (verified on Windows PowerShell 5.1 and PowerShell 7+).
    Because Windows lacks a passive, PID-attributed user-mode named-pipe client check and this
    script does not verify live Claude Code sessions, it reports matches strictly as unverified
    idle candidates without terminating them.
#>
[CmdletBinding()]
param(
    [int]$MinAgeSeconds = 14400,
    [switch]$DryRun,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not ([System.Management.Automation.PSTypeName]'CodexReaper.NativeArgs').Type) {
    Add-Type -Namespace CodexReaper -Name NativeArgs -MemberDefinition @'
        [DllImport("shell32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CommandLineToArgvW(string lpCmdLine, out int pNumArgs);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        public static string[] Split(string cmdLine) {
            if (string.IsNullOrWhiteSpace(cmdLine)) return new string[0];
            int argc = 0;
            IntPtr argv = CommandLineToArgvW(cmdLine, out argc);
            if (argv == IntPtr.Zero) return new string[0];
            try {
                string[] result = new string[argc];
                for (int i = 0; i < argc; i++) {
                    IntPtr ptr = Marshal.ReadIntPtr(argv, i * IntPtr.Size);
                    result[i] = Marshal.PtrToStringUni(ptr) ?? "";
                }
                return result;
            } finally {
                LocalFree(argv);
            }
        }
'@
}

$script:logWriteFailed = $false
$script:LogFilePath = $LogPath
if ($DryRun) {
    Write-Verbose 'Explicit -DryRun specified (report-only default).'
}

function Write-LogLine {
    param(
        [string]$Message,
        [string]$Path = $script:LogFilePath
    )
    Write-Output $Message
    if ($Path) {
        try {
            $dir = Split-Path -Parent $Path
            if ($dir -and -not (Test-Path -LiteralPath $dir)) {
                New-Item -ItemType Directory -Force -Path $dir | Out-Null
            }
            Add-Content -LiteralPath $Path -Value $Message -Encoding UTF8 -ErrorAction Stop
        } catch {
            [Console]::Error.WriteLine("ERROR: Failed to write log '$Path': $($_.Exception.Message)")
            $script:logWriteFailed = $true
        }
    }
}

function Test-BrokerInvocation {
    param([string[]]$Argv)
    if (-not $Argv -or $Argv.Length -lt 3) { return $false }
    $exe = [System.IO.Path]::GetFileName($Argv[0]).ToLowerInvariant()
    if ($exe -ne 'node.exe' -and $exe -ne 'node') { return $false }
    $script = $Argv[1].Replace('\', '/').ToLowerInvariant()
    if (-not $script.EndsWith('/scripts/app-server-broker.mjs')) { return $false }
    if ($script.IndexOf('/openai-codex/') -lt 0) { return $false }
    return ($Argv[2] -eq 'serve')
}

function Get-ArgvFlag {
    param(
        [string[]]$Argv,
        [string]$Flag
    )
    $prefix = "$Flag="
    for ($i = 0; $i -lt $Argv.Length; $i++) {
        $tok = $Argv[$i]
        if ($tok -eq $Flag -and ($i + 1) -lt $Argv.Length) {
            return $Argv[$i + 1]
        }
        if ($tok.StartsWith($prefix)) {
            return $tok.Substring($prefix.Length)
        }
    }
    return $null
}

function Get-AllProcessMap {
    $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, CreationDate, CommandLine, Name)
    $byPid = @{}
    foreach ($p in $all) {
        $byPid[[int]$p.ProcessId] = $p
    }
    return [pscustomobject]@{
        All   = $all
        ByPid = $byPid
    }
}

function Test-OwnedByCurrentUser {
    param(
        [object]$CimProc,
        [string]$CurrentSid
    )
    try {
        $sidRes = Invoke-CimMethod -InputObject $CimProc -MethodName GetOwnerSid -ErrorAction Stop
        return ($sidRes.ReturnValue -eq 0 -and $sidRes.Sid -eq $CurrentSid)
    } catch {
        return $false
    }
}

function Test-ParentGone {
    param(
        [object]$Proc,
        [hashtable]$AllByPid
    )
    $ppid = [int]$Proc.ParentProcessId
    if (-not $AllByPid.ContainsKey($ppid)) { return $true }
    $parent = $AllByPid[$ppid]
    if ($parent.CreationDate -and $Proc.CreationDate -and $parent.CreationDate.ToUniversalTime() -gt $Proc.CreationDate.ToUniversalTime()) {
        return $true
    }
    return $false
}

function Get-ProcessDescendant {
    param(
        [int]$RootPid,
        [hashtable]$AllByPid,
        [object[]]$AllProcs
    )
    $byParent = @{}
    foreach ($p in $AllProcs) {
        $ppid = [int]$p.ParentProcessId
        if (-not $byParent.ContainsKey($ppid)) {
            $byParent[$ppid] = [System.Collections.Generic.List[object]]::new()
        }
        $byParent[$ppid].Add($p)
    }
    $result = [System.Collections.Generic.List[object]]::new()
    $stack = [System.Collections.Generic.Stack[int]]::new()
    $seen = [System.Collections.Generic.HashSet[int]]::new()
    $incomplete = $false
    $stack.Push($RootPid)
    [void]$seen.Add($RootPid)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $curProc = $AllByPid[$cur]
        if (-not $curProc -or -not $curProc.CreationDate) {
            $incomplete = $true
            continue
        }
        if ($byParent.ContainsKey($cur)) {
            foreach ($child in $byParent[$cur]) {
                $cid = [int]$child.ProcessId
                if (-not $child.CreationDate) {
                    $incomplete = $true
                    continue
                }
                if ($child.CreationDate.ToUniversalTime() -lt $curProc.CreationDate.ToUniversalTime()) {
                    continue
                }
                if ($seen.Add($cid)) {
                    $result.Add($child)
                    $stack.Push($cid)
                }
            }
        }
    }
    return [pscustomobject]@{
        Incomplete  = $incomplete
        Descendants = $result.ToArray()
    }
}

function Open-VerifiedProcessHandle {
    param(
        [int]$TargetPid,
        [datetime]$ExpectedCimCreation
    )
    $gp = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
    if (-not $gp) { return $null }
    try {
        $cimCheck = Get-CimInstance Win32_Process -Filter "ProcessId = $TargetPid" -Property CreationDate -ErrorAction Stop
        if (-not $cimCheck -or $cimCheck.CreationDate -ne $ExpectedCimCreation) {
            $gp.Dispose()
            return $null
        }
        [void]$gp.Handle
        return $gp
    } catch {
        $gp.Dispose()
        return $null
    }
}

$nowUtc = [datetime]::UtcNow
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$initial = Get-AllProcessMap

# Query ownership ONLY for matching broker candidates (avoids O(N) CIM calls per run).
$candidates = [System.Collections.Generic.List[object]]::new()
foreach ($p in $initial.All) {
    if (-not $p.Name -or $p.Name -ine 'node.exe') { continue }
    if (-not $p.CommandLine -or -not $p.CreationDate) { continue }
    $argv = [CodexReaper.NativeArgs]::Split($p.CommandLine)
    if (-not (Test-BrokerInvocation -Argv $argv)) { continue }
    if (-not (Test-OwnedByCurrentUser -CimProc $p -CurrentSid $currentSid)) { continue }
    if (-not (Test-ParentGone -Proc $p -AllByPid $initial.ByPid)) { continue }
    $ageSec = [int]($nowUtc - $p.CreationDate.ToUniversalTime()).TotalSeconds
    if ($ageSec -lt $MinAgeSeconds) { continue }
    $candidates.Add([pscustomobject]@{
        Pid          = [int]$p.ProcessId
        CreationDate = $p.CreationDate
        AgeSeconds   = $ageSec
        Argv         = $argv
    })
}

$reported = 0
foreach ($cand in $candidates) {
    $handles = @{}
    try {
        $snap1 = Get-AllProcessMap
        if (-not $snap1.ByPid.ContainsKey($cand.Pid)) { continue }
        $b1 = $snap1.ByPid[$cand.Pid]
        if ($b1.CreationDate -ne $cand.CreationDate) { continue }
        if (-not (Test-OwnedByCurrentUser -CimProc $b1 -CurrentSid $currentSid)) { continue }
        if (-not (Test-ParentGone -Proc $b1 -AllByPid $snap1.ByPid)) { continue }

        $desc1 = Get-ProcessDescendant -RootPid $cand.Pid -AllByPid $snap1.ByPid -AllProcs $snap1.All
        if ($desc1.Incomplete) { continue }
        $kids1 = @($desc1.Descendants)
        $foreignChild = $false
        $tree1 = @{}
        $tree1[$cand.Pid] = $b1.CreationDate
        foreach ($k in $kids1) {
            if (-not (Test-OwnedByCurrentUser -CimProc $k -CurrentSid $currentSid)) {
                $foreignChild = $true
                break
            }
            $tree1[[int]$k.ProcessId] = $k.CreationDate
        }
        if ($foreignChild) { continue }

        # Acquire and verify ALL handles first, then sample initial CPU right before sleeping.
        $sampleFailed = $false
        foreach ($tp in $tree1.Keys) {
            $h = Open-VerifiedProcessHandle -TargetPid $tp -ExpectedCimCreation $tree1[$tp]
            if (-not $h) { $sampleFailed = $true; break }
            $handles[$tp] = $h
        }
        if ($sampleFailed) { continue }

        $cpu1 = @{}
        foreach ($tp in $tree1.Keys) {
            $h = $handles[$tp]
            $h.Refresh()
            if ($h.HasExited) { $sampleFailed = $true; break }
            $cpu1[$tp] = $h.TotalProcessorTime.Ticks
        }
        if ($sampleFailed) { continue }

        Start-Sleep -Seconds 1

        # Measure CPU deltas in integer 100ns ticks immediately after 1s sleep.
        $cpu2 = @{}
        $exited = $false
        foreach ($tp in $tree1.Keys) {
            $h = $handles[$tp]
            $h.Refresh()
            if ($h.HasExited) { $exited = $true; break }
            $cpu2[$tp] = $h.TotalProcessorTime.Ticks
        }
        if ($exited) { continue }

        $snap2 = Get-AllProcessMap
        if (-not $snap2.ByPid.ContainsKey($cand.Pid) -or $snap2.ByPid[$cand.Pid].CreationDate -ne $cand.CreationDate) {
            continue
        }
        $desc2 = Get-ProcessDescendant -RootPid $cand.Pid -AllByPid $snap2.ByPid -AllProcs $snap2.All
        if ($desc2.Incomplete) { continue }
        $kids2 = @($desc2.Descendants)
        $tree2 = @{}
        $tree2[$cand.Pid] = $snap2.ByPid[$cand.Pid].CreationDate
        foreach ($k in $kids2) {
            if (-not (Test-OwnedByCurrentUser -CimProc $k -CurrentSid $currentSid)) {
                $foreignChild = $true
                break
            }
            $tree2[[int]$k.ProcessId] = $k.CreationDate
        }
        if ($foreignChild -or $tree1.Count -ne $tree2.Count) { continue }

        $changed = $false
        [long]$totalCpuDeltaTicks = 0
        foreach ($tp in $tree1.Keys) {
            if (-not $tree2.ContainsKey($tp) -or $tree2[$tp] -ne $tree1[$tp]) {
                $changed = $true; break
            }
            $deltaTicks = [long]$cpu2[$tp] - [long]$cpu1[$tp]
            if ($deltaTicks -gt 0) { $totalCpuDeltaTicks += $deltaTicks }
        }
        # 500,000 ticks = 50ms (exact integer comparison avoids double rounding).
        if ($changed -or $totalCpuDeltaTicks -ge 500000L) { continue }

        $kidCount = [math]::Max(0, $tree2.Count - 1)
        $endpoint = Get-ArgvFlag -Argv $cand.Argv -Flag '--endpoint'
        $ts = (Get-Date).ToString('s')
        Write-LogLine "[$ts] REPORT-ONLY idle broker candidate (endpoint processes only; session/client/ephemeral-child unverified) PID=$($cand.Pid) age=$($cand.AgeSeconds)s kids=$kidCount endpoint=$endpoint"
        $reported++
    } finally {
        foreach ($h in $handles.Values) {
            try {
                $h.Dispose()
            } catch {
                Write-Verbose "Ignoring process handle dispose error: $($_.Exception.Message)"
            }
        }
    }
}

if ($reported -eq 0) {
    $ts = (Get-Date).ToString('s')
    Write-LogLine "[$ts] REPORT-ONLY 0 idle broker candidates found (matched detached candidates=$($candidates.Count))"
}

if ($script:logWriteFailed) {
    exit 1
}
