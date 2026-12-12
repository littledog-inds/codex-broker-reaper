# codex-broker-reaper

Reaps idle, detached `app-server-broker.mjs` daemons — along with their `codex app-server` and `node_repl` child trees — left behind by the Claude Code [`openai/codex-plugin-cc`](https://github.com/openai/codex-plugin-cc) plugin.

## Check if you are affected right now

**macOS / Linux:**

```bash
ps -axo pid,ppid,etime,rss,command | grep -E "app-server-broker\.mjs|codex app-server|cua_node/bin/node_repl" | grep -v grep
```

**Windows (PowerShell):**

```powershell
Get-CimInstance Win32_Process |
  Where-Object { $_.CommandLine -match 'app-server-broker\.mjs|codex app-server|node_repl' } |
  Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine
```

If you see detached `app-server-broker.mjs` processes (`PPID 1` on macOS/Linux, or an exited parent PID on Windows) that are hours or days old, this tool is for you.

## Why this happens

In [`openai/codex-plugin-cc`](https://github.com/openai/codex-plugin-cc) (`v1.0.6`, commit [`db52e28f`](https://github.com/openai/codex-plugin-cc/tree/db52e28f4d9ded852ab3942cea316258ae4ef346)), the plugin launches one detached background broker per workspace so repeated Claude Code hook calls can reuse a single `codex app-server` over a Unix socket or Windows named pipe:

- [`scripts/app-server-broker.mjs`](https://github.com/openai/codex-plugin-cc/blob/db52e28f4d9ded852ab3942cea316258ae4ef346/plugins/codex/scripts/app-server-broker.mjs) — the long-lived daemon. It has **no idle timeout**; it exits only on an explicit JSON-RPC `broker/shutdown` call or `SIGINT`/`SIGTERM`.
- [`hooks/hooks.json`](https://github.com/openai/codex-plugin-cc/blob/db52e28f4d9ded852ab3942cea316258ae4ef346/plugins/codex/hooks/hooks.json) — relies on Claude Code's `SessionEnd` hook to shut the broker down.
- [`scripts/lib/broker-lifecycle.mjs`](https://github.com/openai/codex-plugin-cc/blob/db52e28f4d9ded852ab3942cea316258ae4ef346/plugins/codex/scripts/lib/broker-lifecycle.mjs) — spawns the detached broker and sends `broker/shutdown` when `SessionEnd` runs.
- [`scripts/lib/broker-endpoint.mjs`](https://github.com/openai/codex-plugin-cc/blob/db52e28f4d9ded852ab3942cea316258ae4ef346/plugins/codex/scripts/lib/broker-endpoint.mjs) — binds `unix:<sessionDir>/broker.sock` on macOS/Linux and `pipe:\\.\pipe\<sessionDir>-codex-app-server` on Windows.

Whenever a Claude Code session ends without firing `SessionEnd`, the entire detached process tree stays alive until the next reboot:

1. `node .../openai-codex/codex/<ver>/scripts/app-server-broker.mjs serve ...`
2. `codex app-server`
3. Every `node_repl` code-mode worker spawned by that `codex app-server` (often 10–60 per broker).

### Common scenarios where this leaks

- **Closing a terminal tab, tmux pane, or IDE window** instead of exiting Claude Code cleanly with `/exit`.
- **Dropped SSH or remote sessions** — e.g., a laptop sleeping or changing networks while connected to an always-on Mac Studio or Linux workstation.
- **Force-quitting a hung session** (`Ctrl-C` spam, `kill -9`, Activity Monitor / Task Manager force-quit, or an OOM kill).
- **Working across multiple repos or git worktrees over several days** without rebooting. Each workspace starts its own detached broker; over a week on an Apple Silicon Mac Studio, we observed **16 leaked brokers**, **15 `codex app-server` processes**, and **365 idle `node_repl` workers** alive for 8+ days (~2.7 GB RSS pinned in memory/swap).

### What is *not* affected

This leak is specific to the **Claude Code `openai-codex` plugin**:

- **`codex exec` (CLI / scripts / automation):** spawns `node_repl` directly under `codex exec` and tears them down when the command exits.
- **Interactive `codex` TUI / Codex Desktop app:** holds its `app-server` and `node_repl` workers only while that terminal tab or desktop app stays open.

## Platform status & roadmap

Cross-platform scripts and installers are tracked in open issues and PRs:

| Platform | Scheduler | Status | Tracking |
| --- | --- | --- | --- |
| **macOS** | `LaunchAgent` (`com.local.codex-broker-reaper`) | Verified live on Apple Silicon macOS | Initial implementation PR |
| **Linux / WSL** | `systemd --user` timer (`codex-broker-reaper.timer`) | Draft — needs live test against a leaked Linux broker | [#1](https://github.com/littledog-inds/codex-broker-reaper/issues/1) |
| **Windows** | PowerShell + Task Scheduler (`CodexBrokerReaper`) | Draft — needs live test against a leaked Windows broker | [#2](https://github.com/littledog-inds/codex-broker-reaper/issues/2) |
| **CI** | Python, ShellCheck, PSScriptAnalyzer, actionlint | Planned | [#3](https://github.com/littledog-inds/codex-broker-reaper/issues/3) |

## Design principles (fail-closed safety)

Every platform reaper in this repo follows the same safety contract before touching any process:

1. **Current user only:** inspects and signals only processes owned by the invoking user.
2. **Exact broker invocation:** parses the OS argument vector (`KERN_PROCARGS2` on macOS, `/proc/<pid>/cmdline` on Linux, tokenized `CommandLine` on Windows) and matches only `node` running `.../openai-codex/.../scripts/app-server-broker.mjs serve`. Active `codex exec` jobs, interactive `codex` TUIs, and Codex Desktop are never matched.
3. **Detached / orphaned only:** requires a detached parent (`PID 1` on macOS/Linux, `systemd --user` on Linux, or an exited/recycled parent PID on Windows).
4. **Age floor:** skips brokers younger than 4 hours (`14400` seconds) by default.
5. **No active clients (fail-closed):** refuses to reap when a client is connected or when client state cannot be verified.
6. **Whole-tree idle check:** compares cumulative CPU time over a 1-second window across the broker and all descendants and aborts if membership or start identity changes.
7. **Graceful shutdown first:** verifies the connected Unix socket or named-pipe server PID before sending JSON-RPC `broker/shutdown`, and binds any forced escalation to verified process identity rather than a raw PID.

## When this repo becomes obsolete

Once [`openai/codex-plugin-cc`](https://github.com/openai/codex-plugin-cc) adds an idle timeout to `app-server-broker.mjs` (for example, exiting after 30 minutes with zero open client sockets and no active request), uninstall the scheduler and retire this workaround.

## License

[MIT](LICENSE)
