# codex-broker-reaper

A safety-first reaper for leaked background brokers left behind by the **Claude Code [`openai/codex-plugin-cc`](https://github.com/openai/codex-plugin-cc) plugin** (`codex@openai-codex`).

> **Scope:** This tool is **only** for the Claude Code `openai-codex` plugin. Standalone `codex exec` runs, interactive `codex` TUI tabs, and the Codex Desktop app tear down their own helpers on exit and are never touched.

## When this occurs

The `openai-codex` plugin (`v1.0.6`, commit [`db52e28f`](https://github.com/openai/codex-plugin-cc/tree/db52e28f4d9ded852ab3942cea316258ae4ef346)) spawns a detached background daemon (`app-server-broker.mjs serve`) per workspace with **no idle timeout** and relies exclusively on Claude Code's `SessionEnd` hook to shut it down.

Whenever a Claude Code session ends without firing `SessionEnd`, the detached broker, its `codex app-server`, and **10–60 `node_repl` code-mode workers** per broker stay pinned in RAM/swap until reboot:

- **Closing a terminal tab, tmux pane, or IDE window** instead of exiting Claude Code cleanly with `/exit`.
- **Dropped SSH or remote sessions** — e.g., a laptop sleeping or switching Wi-Fi while connected to an always-on Mac Studio or Linux workstation.
- **Force-quitting a hung session** (`Ctrl-C` spam, `kill -9`, Activity Monitor / Task Manager force-quit, or an OOM kill).
- **Working across multiple repos or git worktrees over several days** without rebooting. On an Apple Silicon Mac Studio after a week of normal work, we observed **16 leaked brokers**, **15 `codex app-server` processes**, and **365 idle `node_repl` workers** alive for 8+ days (~2.7 GB RSS pinned in memory/swap).

## Check if you are affected right now

**macOS / Linux:**

```bash
ps -axo pid,ppid,etime,rss,command | grep -E "app-server-broker\.mjs|codex app-server|cua_node/bin/node_repl" | grep -v grep
```

**Windows (PowerShell):**

```powershell
Get-CimInstance Win32_Process |
  Where-Object {
    ($_.CommandLine -match 'app-server-broker\.mjs|node_repl') -or
    ($_.Name -ieq 'codex.exe' -and $_.CommandLine -match '(^|\s)app-server(\s|$)')
  } |
  Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine
```

Because `openai-codex` spawns its broker detached from a short-lived launcher, a healthy broker also shows `PPID 1` (or an exited Windows parent) while its Claude Code session is open. Treat rows that are hours or days old as **candidates** and confirm the owning Claude Code session has ended before shutting anything down.

## Technical root cause in `openai/codex-plugin-cc`

- [`plugins/codex/scripts/app-server-broker.mjs`](https://github.com/openai/codex-plugin-cc/blob/db52e28f4d9ded852ab3942cea316258ae4ef346/plugins/codex/scripts/app-server-broker.mjs) — long-lived daemon with no idle timer; exits only on JSON-RPC `broker/shutdown` or `SIGINT`/`SIGTERM`.
- [`plugins/codex/hooks/hooks.json`](https://github.com/openai/codex-plugin-cc/blob/db52e28f4d9ded852ab3942cea316258ae4ef346/plugins/codex/hooks/hooks.json) — depends on Claude Code's `SessionEnd` hook for teardown.
- [`plugins/codex/scripts/lib/broker-lifecycle.mjs`](https://github.com/openai/codex-plugin-cc/blob/db52e28f4d9ded852ab3942cea316258ae4ef346/plugins/codex/scripts/lib/broker-lifecycle.mjs) — launches the detached broker and sends `broker/shutdown` from `SessionEnd`.
- [`plugins/codex/scripts/lib/broker-endpoint.mjs`](https://github.com/openai/codex-plugin-cc/blob/db52e28f4d9ded852ab3942cea316258ae4ef346/plugins/codex/scripts/lib/broker-endpoint.mjs) — binds `unix:<sessionDir>/broker.sock` on macOS/Linux and `pipe:\\.\pipe\<sanitized-sessionDir-basename>-codex-app-server` on Windows.

### Related upstream issues & PRs

This leak is widely reported in [`openai/codex-plugin-cc`](https://github.com/openai/codex-plugin-cc) (no commits merged since July 8, 2026):

- [`openai/codex-plugin-cc#108`](https://github.com/openai/codex-plugin-cc/issues/108) — Broker process not cleaned up on session exit (no idle timeout).
- [`openai/codex-plugin-cc#543`](https://github.com/openai/codex-plugin-cc/issues/543) — Brokers never self-terminate, leaking process trees and RAM.
- [`openai/codex-plugin-cc#605`](https://github.com/openai/codex-plugin-cc/issues/605) — Brokers leak permanently when `SessionEnd` does not fire.
- [`openai/codex-plugin-cc#842`](https://github.com/openai/codex-plugin-cc/issues/842) — Code-mode `node_repl` children accumulate unreaped for the life of a broker.
- [`openai/codex-plugin-cc#380`](https://github.com/openai/codex-plugin-cc/issues/380) — `SessionEnd` cleanup misses brokers across different `cwd` / git worktrees even on graceful `/quit`.
- [`openai/codex-plugin-cc#416`](https://github.com/openai/codex-plugin-cc/issues/416), [`#718`](https://github.com/openai/codex-plugin-cc/issues/718), [`#782`](https://github.com/openai/codex-plugin-cc/issues/782) — Windows zombie broker + `codex app-server` trees accumulate and lock workspace directories.
- [`openai/codex-plugin-cc#789`](https://github.com/openai/codex-plugin-cc/issues/789) — Long-lived leaked brokers can burn the single-use ChatGPT refresh token (`refresh_token_reused`), logging out all `~/.codex` clients.
- Open upstream fix PRs (unmerged): [`#457`](https://github.com/openai/codex-plugin-cc/pull/457), [`#580`](https://github.com/openai/codex-plugin-cc/pull/580), [`#652`](https://github.com/openai/codex-plugin-cc/pull/652), [`#660`](https://github.com/openai/codex-plugin-cc/pull/660), [`#680`](https://github.com/openai/codex-plugin-cc/pull/680), [`#814`](https://github.com/openai/codex-plugin-cc/pull/814).

## Platform status & roadmap

| Platform | Scheduler | Mode | Status | Tracking |
| --- | --- | --- | --- | --- |
| **macOS** | `LaunchAgent` (`com.local.codex-broker-reaper`) | **Report-only** detector & scheduled monitor | Verified live on Apple Silicon macOS | [#4](https://github.com/littledog-inds/codex-broker-reaper/issues/4) |
| **Linux / WSL** | `systemd --user` timer (`codex-broker-reaper.timer`) | **Report-only** detector & scheduled monitor | Verified live on Ubuntu 26.04 (WSL2 `systemd --user`) | [#1](https://github.com/littledog-inds/codex-broker-reaper/issues/1) |
| **Windows** | PowerShell + per-user Task Scheduler (`CodexBrokerReaper-<SID>`) | **Report-only** detector & scheduled monitor | Verified live on Windows (PS 5.1 & PS 7) | [#2](https://github.com/littledog-inds/codex-broker-reaper/issues/2) |
| **Opt-in `--apply`** | Safe shutdown + workspace `broker.json` retirement | Available (`--apply --best-effort-shutdown`; Linux-only `--force-kill`, host PID namespace required) | Verified live on Apple Silicon macOS + unit tests | [#5](https://github.com/littledog-inds/codex-broker-reaper/issues/5) |
| **CI** | Python, ShellCheck, PSScriptAnalyzer, actionlint, zizmor | Active | Enabled (`ci.yml`) | [#3](https://github.com/littledog-inds/codex-broker-reaper/issues/3) |

## Safety guards (fail-closed)

1. **Report-only by default:** scheduled LaunchAgents, systemd timers, and Task Scheduler jobs run strictly report-only without sending signals or modifying `openai-codex` state files. Manual opt-in shutdown (`--apply --best-effort-shutdown`, macOS/Linux) checks that zero live Claude Code sessions or `SessionEnd` hooks are running, verifies peer identity (`LOCAL_PEERPID`/`LOCAL_PEERCRED` on macOS, `SO_PEERCRED` on Linux + kernel start key) and explicit JSON-RPC `broker/shutdown` acknowledgement, pins the matching workspace `broker.json` inode, and durably neutralizes `pid: null` before sending shutdown (keeping `endpoint` and `logFile`/`pidFile`/`sessionDir` intact during Phase 1, then clearing `endpoint: null` and removing stale deletion paths once the broker is confirmed dead and its socket is gone). Because process scans are point-in-time snapshots and `openai/codex-plugin-cc v1.0.6` does not lock `broker.json` or provide an atomic shutdown-if-idle RPC, operators must keep Claude Code sessions closed until `--apply` exits.
2. **Current user only:** inspects only brokers owned by the invoking user; skips any broker whose process tree includes a descendant owned by another UID (or restricted Linux `/proc` `hidepid>0`).
3. **Exact broker invocation:** parses the OS argument vector (`KERN_PROCARGS2` on macOS, `/proc/<pid>/cmdline` on Linux, native `CommandLineToArgvW` + `node.exe` image check on Windows) and matches only verified Node executables running `.../openai-codex/.../scripts/app-server-broker.mjs serve`.
4. **Detached / orphaned only:** requires `PPID 1` (macOS/Linux), exact `systemd --user` (Linux), or an exited/recycled parent PID checked against the unfiltered OS process table in UTC (Windows).
5. **Live Claude Code session & standalone Codex veto (macOS/Linux):** skips candidates whenever any live Claude Code session (`claude`, versioned `~/.local/share/claude/versions/*`, or Node `@anthropic-ai/claude-code`) owned by the user is active, whenever any live non-zombie userspace process cannot be inspected, or whenever any descendant in the broker tree is a protected standalone Codex invocation (`codex exec`, interactive `codex` TUI, etc.).
6. **Socket & whole-tree idle check (macOS/Linux):** verifies zero connected/queued Unix socket clients (`PROC_PIDFDSOCKETINFO` `soi_qlen` + `lsof` kernel socketpair peer correlation on macOS; exact-field `ss -xp` on Linux) and `< 50ms` cumulative CPU delta over 1 second (integer nanoseconds / ticks) across the broker and every descendant. *(Windows verifies process-tree CPU idleness only and stays report-only: passive NPFS directory queries report total pipe instances including libuv's internal listening backlog without server/client PIDs, while opening the pipe triggers an active server accept.)*
7. **Pinned-only Linux escalation (`--force-kill`):** never signals unpinned PIDs; `--force-kill` is Linux-only, pins the entire tree via `os.pidfd_open()` before sending `broker/shutdown`, requires explicit RPC acknowledgement first, and re-verifies every safety precondition before both `SIGTERM` and `SIGKILL`.

## Usage

### Run a one-off check

```bash
# macOS / Linux (Python 3.9+, stdlib only — report-only by default)
python3 scripts/reap-codex-brokers.py --dry-run

# Manual opt-in graceful shutdown (only when zero Claude Code sessions are open)
python3 scripts/reap-codex-brokers.py --apply --best-effort-shutdown

# Linux-only: optional pidfd escalation if a broker hangs after acknowledging broker/shutdown
python3 scripts/reap-codex-brokers.py --apply --best-effort-shutdown --force-kill
```

```powershell
# Windows (PowerShell 5.1 or PowerShell 7+, report-only)
.\windows\reap-codex-brokers.ps1
```

### macOS (`LaunchAgent`, report-only every 30 minutes)

```bash
./macos/install.sh
```

Logs go to `~/Library/Logs/codex-broker-reaper.log`. Check or remove:

```bash
launchctl list | grep codex-broker-reaper
./macos/uninstall.sh
```

### Linux / WSL (`systemd --user` timer, report-only every 30 minutes)

```bash
./linux/install.sh
```

Check or remove:

```bash
systemctl --user status codex-broker-reaper.timer
journalctl --user -u codex-broker-reaper.service -n 20
./linux/uninstall.sh
```

### Windows (Task Scheduler, report-only every 30 minutes)

```powershell
.\windows\install.ps1
```

Logs go to `%LOCALAPPDATA%\codex-broker-reaper\reaper.log`. Remove with:

```powershell
.\windows\uninstall.ps1
```

## When this repo becomes obsolete

Once [`openai/codex-plugin-cc`](https://github.com/openai/codex-plugin-cc) adds an idle timeout to `app-server-broker.mjs` (for example, exiting after 30 minutes with zero open client sockets and no active request), uninstall the scheduler and retire this workaround.

## License

[MIT](LICENSE)
