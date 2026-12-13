"""Unit tests for scripts/reap-codex-brokers.py (stdlib only, cross-platform)."""
import base64
import contextlib
import errno
import importlib.util
import io
import json
import os
import pathlib
import platform
import signal
import socket
import stat
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "reap-codex-brokers.py"


def _load_reaper():
    spec = importlib.util.spec_from_file_location("reap_codex_brokers", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


reaper = _load_reaper()


class TestBrokerArgv(unittest.TestCase):
    def test_matches_standard_broker(self):
        argv = [
            "/usr/local/bin/node",
            "/Users/dev/.claude/plugins/cache/openai-codex/codex/1.0.6/scripts/app-server-broker.mjs",
            "serve",
            "--endpoint",
            "unix:/tmp/cxc-abc/broker.sock",
        ]
        self.assertTrue(reaper.is_broker_argv(argv))

    def test_matches_versioned_node_and_spaces_in_path(self):
        argv = [
            "/opt/homebrew/bin/node-22.12",
            "/Users/dev name/.claude/plugins/cache/openai-codex/codex/1.0.6/scripts/app-server-broker.mjs",
            "serve",
        ]
        self.assertTrue(reaper.is_broker_argv(argv))

    def test_rejects_non_node_or_wrong_subcommand(self):
        base = "/home/u/.claude/plugins/cache/openai-codex/codex/1.0.6/scripts/app-server-broker.mjs"
        self.assertFalse(reaper.is_broker_argv(["python3", base, "serve"]))
        self.assertFalse(reaper.is_broker_argv(["node_repl", base, "serve"]))
        self.assertFalse(reaper.is_broker_argv(["node", base, "status"]))
        self.assertFalse(reaper.is_broker_argv(["node", "/tmp/scripts/app-server-broker.mjs", "serve"]))
        self.assertFalse(reaper.is_broker_argv(["node", base]))
        self.assertFalse(reaper.is_broker_argv([]))
        self.assertFalse(reaper.is_broker_argv(None))


class TestExtractArgvFlag(unittest.TestCase):
    def test_separate_and_equals_forms(self):
        argv = [
            "node",
            "broker.mjs",
            "serve",
            "--endpoint",
            "unix:/tmp/dir with spaces/broker.sock",
            "--pid-file=/tmp/broker.pid",
        ]
        self.assertEqual(
            reaper.extract_argv_flag(argv, "--endpoint"),
            "unix:/tmp/dir with spaces/broker.sock",
        )
        self.assertEqual(reaper.extract_argv_flag(argv, "--pid-file"), "/tmp/broker.pid")
        self.assertIsNone(reaper.extract_argv_flag(argv, "--missing"))

    def test_dangling_flag_returns_none(self):
        self.assertIsNone(reaper.extract_argv_flag(["node", "broker.mjs", "--endpoint"], "--endpoint"))


class TestFormatAge(unittest.TestCase):
    def test_formats_sub_day_and_multi_day(self):
        self.assertEqual(reaper.format_age(0), "00:00:00")
        self.assertEqual(reaper.format_age(3661), "01:01:01")
        self.assertEqual(reaper.format_age(86400), "1d00h00m")
        self.assertEqual(reaper.format_age(90125), "1d01h02m")


class TestClaudeSessionArgv(unittest.TestCase):
    def test_broker_is_not_claude_session(self):
        argv = [
            "/usr/bin/node",
            "/home/u/.claude/plugins/cache/openai-codex/codex/1.0.6/scripts/app-server-broker.mjs",
            "serve",
        ]
        self.assertFalse(reaper.is_claude_session_argv(argv, 100))

    def test_in_flight_session_end_hook_is_treated_as_active_claude(self):
        hook_argv = [
            "/usr/bin/node",
            "/home/u/.claude/plugins/cache/openai-codex/codex/1.0.6/scripts/session-lifecycle-hook.mjs",
            "SessionEnd",
        ]
        unrelated_argv = [
            "/usr/bin/node",
            "/srv/openai-codex/server.js",
        ]
        with mock.patch.object(reaper, "get_process_exe_path", return_value="/usr/bin/node"), mock.patch.object(
            reaper, "_resolve_target_path", side_effect=lambda _, tok: tok
        ):
            self.assertTrue(reaper.is_claude_session_argv(hook_argv, 109))
            # --disable-proto takes a separated value ('throw'); hook script after it must still be recognized.
            self.assertTrue(
                reaper.is_claude_session_argv(
                    [hook_argv[0], "--disable-proto", "throw", hook_argv[1], hook_argv[2]], 109
                )
            )
            # Local checkout outside marketplace cache must also veto shutdown.
            self.assertTrue(
                reaper.is_claude_session_argv(
                    [
                        "/usr/bin/node",
                        "/home/u/src/codex-plugin-cc/plugins/codex/scripts/session-lifecycle-hook.mjs",
                        "session-end",
                    ],
                    111,
                )
            )
            self.assertFalse(reaper.is_claude_session_argv(unrelated_argv, 110))

    def test_native_claude_and_versioned_binary(self):
        with mock.patch.object(reaper, "get_process_exe_path", return_value="/usr/local/bin/claude"):
            self.assertTrue(reaper.is_claude_session_argv(["claude", "--resume"], 101))
        with mock.patch.object(
            reaper,
            "get_process_exe_path",
            return_value="/home/u/.local/share/claude/versions/2.1.50",
        ):
            self.assertTrue(reaper.is_claude_session_argv(["2.1.50"], 102))

    def test_node_claude_package_and_flags(self):
        with mock.patch.object(reaper, "get_process_exe_path", return_value="/usr/bin/node"), mock.patch.object(
            reaper, "_resolve_target_path", return_value="/opt/app/server.js"
        ):
            self.assertTrue(
                reaper.is_claude_session_argv(
                    ["node", "--no-warnings", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"],
                    103,
                )
            )
            self.assertTrue(
                reaper.is_claude_session_argv(
                    ["node", "--require", "preload.js", "--", "/opt/bin/claude"],
                    104,
                )
            )
            self.assertFalse(reaper.is_claude_session_argv(["node", "-e", "console.log(1)"], 105))
            self.assertFalse(
                reaper.is_claude_session_argv(["node", "--require", "preload.js", "/opt/app/server.js"], 106)
            )
            # Unknown node option fails closed.
            self.assertTrue(reaper.is_claude_session_argv(["node", "--unknown-flag", "/opt/app/server.js"], 107))

    def test_unresolvable_node_entry_fails_closed(self):
        with mock.patch.object(reaper, "get_process_exe_path", return_value="/usr/bin/node"), mock.patch.object(
            reaper, "_resolve_target_path", return_value=None
        ):
            self.assertTrue(reaper.is_claude_session_argv(["node", "./relative-entry.js"], 108))


class TestLinuxHidepidParsing(unittest.TestCase):
    def test_detects_hidepid_mounts(self):
        mounts_ok = "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
        mounts_zero = "proc /proc proc rw,relatime,hidepid=0 0 0\n"
        mounts_off = "proc /proc proc rw,relatime,hidepid=off 0 0\n"
        mounts_two = "proc /proc proc rw,relatime,hidepid=2 0 0\n"
        mounts_invisible = "proc /proc proc rw,relatime,hidepid=invisible 0 0\n"
        mounts_missing = "tmpfs /tmp tmpfs rw 0 0\n"

        with mock.patch.object(reaper.platform, "system", return_value="Linux"):
            with mock.patch("builtins.open", return_value=io.StringIO(mounts_ok)):
                self.assertFalse(reaper.linux_proc_is_restricted())
            with mock.patch("builtins.open", return_value=io.StringIO(mounts_zero)):
                self.assertFalse(reaper.linux_proc_is_restricted())
            with mock.patch("builtins.open", return_value=io.StringIO(mounts_off)):
                self.assertFalse(reaper.linux_proc_is_restricted())
            with mock.patch("builtins.open", return_value=io.StringIO(mounts_two)):
                self.assertTrue(reaper.linux_proc_is_restricted())
            with mock.patch("builtins.open", return_value=io.StringIO(mounts_invisible)):
                self.assertTrue(reaper.linux_proc_is_restricted())
            with mock.patch("builtins.open", return_value=io.StringIO(mounts_missing)):
                self.assertTrue(reaper.linux_proc_is_restricted())
            with mock.patch("builtins.open", side_effect=OSError("permission denied")):
                self.assertTrue(reaper.linux_proc_is_restricted())

    def test_non_linux_is_false(self):
        with mock.patch.object(reaper.platform, "system", return_value="Darwin"):
            self.assertFalse(reaper.linux_proc_is_restricted())


class TestProcessDescendants(unittest.TestCase):
    def test_traverses_tree_without_unrelated_procs(self):
        edges = [
            (10, 1, 501),
            (20, 10, 501),
            (30, 20, 501),
            (31, 20, 501),
            (99, 1, 501),
            (100, 99, 501),
        ]
        kids = reaper.get_all_descendants(10, edges)
        self.assertEqual(sorted(kids), [(20, 501), (30, 501), (31, 501)])


class TestMacosLsofPeerCorrelation(unittest.TestCase):
    def _fake_sock_stat(self, uid=501):
        return os.stat_result((stat.S_IFSOCK | 0o600, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    def test_allows_internal_tree_socketpair_and_blocks_external_peer(self):
        sock = "/tmp/cxc-1/broker.sock"
        lsof_idle = "\n".join(
            [
                "p100",
                "f15",
                "d0xaaa",
                f"n{sock}",
                "f16",
                "d0xbbb",
                "n->0xccc",
                "p101",
                "f0",
                "d0xccc",
                "n->0xbbb",
            ]
        ).encode("utf-8")
        lsof_worker_conn = "\n".join(
            [
                "p100",
                "f15",
                "d0xaaa",
                f"n{sock}",
                "f16",
                "d0xbbb",
                "n->0xccc",
                "p101",
                "f9",
                "d0xccc",
                "n->0xbbb",
            ]
        ).encode("utf-8")

        with mock.patch.object(reaper.platform, "system", return_value="Darwin"), mock.patch.object(
            reaper.os, "lstat", return_value=self._fake_sock_stat(501)
        ), mock.patch.object(reaper, "find_lsof", return_value="/usr/sbin/lsof"), mock.patch.object(
            reaper, "get_macos_listener_qlen", return_value=(0, 0)
        ):
            # Test REAL _is_codex_app_server_pid for BOTH native codex AND Node-wrapped codex.js!
            for exe, argv in (
                ("/opt/homebrew/bin/codex", ["codex", "app-server"]),
                ("/usr/local/bin/node", ["node", "/opt/node_modules/@openai/codex/bin/codex.js", "app-server"]),
            ):
                with mock.patch.object(reaper, "get_process_exe_path", return_value=exe), mock.patch.object(
                    reaper, "get_process_argv", return_value=argv
                ):
                    with mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_idle):
                        self.assertEqual(reaper.check_socket_idle(sock, 100, 501, tree_pids={100, 101}), "idle")
                        # If peer 101 is outside the broker tree, treat socket as busy.
                        self.assertEqual(reaper.check_socket_idle(sock, 100, 501, tree_pids={100}), "busy")
                    # A non-stdio FD (f9) on a tree member could be an accepted client on broker.sock -> fail closed ('unknown').
                    with mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_worker_conn):
                        self.assertEqual(reaper.check_socket_idle(sock, 100, 501, tree_pids={100, 101}), "unknown")

            # A helper child (102) inside the broker tree inheriting verified app-server (101) stderr (f2) stays idle.
            lsof_inherited_stderr = "\n".join(
                [
                    "p100",
                    "f15",
                    "d0xaaa",
                    f"n{sock}",
                    "f16",
                    "d0xbbb",
                    "n->0xccc",
                    "p101",
                    "f2",
                    "d0xccc",
                    "n->0xbbb",
                    "p102",
                    "f2",
                    "d0xccc",
                    "n->0xbbb",
                ]
            ).encode("utf-8")
            with mock.patch.object(
                reaper, "get_process_exe_path", side_effect=lambda p: "/opt/homebrew/bin/codex" if p == 101 else "/bin/cat"
            ), mock.patch.object(
                reaper, "get_process_argv", side_effect=lambda p: ["codex", "app-server"] if p == 101 else ["cat"]
            ), mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_inherited_stderr):
                self.assertEqual(reaper.check_socket_idle(sock, 100, 501, tree_pids={100, 101, 102}), "idle")

    def test_blocks_nonzero_backlog_or_external_holder(self):
        sock = "/tmp/cxc-1/broker.sock"
        lsof_basic = f"p100\nf15\nd0xaaa\nn{sock}\n".encode("utf-8")
        lsof_holder = f"p100\nf15\nd0xaaa\nn{sock}\np200\nf7\nd0xddd\nn{sock}\n".encode("utf-8")

        with mock.patch.object(reaper.platform, "system", return_value="Darwin"), mock.patch.object(
            reaper.os, "lstat", return_value=self._fake_sock_stat(501)
        ), mock.patch.object(reaper, "find_lsof", return_value="/usr/sbin/lsof"):
            with mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_basic), mock.patch.object(
                reaper, "get_macos_listener_qlen", return_value=(1, 0)
            ):
                self.assertEqual(reaper.check_socket_idle(sock, 100, 501, tree_pids={100}), "busy")

            with mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_holder), mock.patch.object(
                reaper, "get_macos_listener_qlen", return_value=(0, 0)
            ):
                self.assertEqual(reaper.check_socket_idle(sock, 100, 501, tree_pids={100}), "busy")

    def test_reaper_sock_exclusion_allows_only_verified_reaper_connection(self):
        sock = "/tmp/cxc-1/broker.sock"
        fake_reaper_sock = mock.MagicMock()
        fake_reaper_sock.fileno.return_value = 42
        my_pid = os.getpid()
        lsof_only_reaper = "\n".join(
            [
                "p100",
                "f15",
                "d0xaaa",
                f"n{sock}",
                "f17",
                "d0x111",
                "n->0x222",
                f"p{my_pid}",
                "f42",
                "d0x222",
                "n->0x111",
            ]
        ).encode("utf-8")
        lsof_with_extra_client = lsof_only_reaper + b"\np100\nf18\nd0x333\nn->0x444\np555\nf9\nd0x444\nn->0x333\n"
        def fake_inspect_reaper(pid, fd):
            if pid == my_pid and fd == 42:
                return ("connected", (0, 0), 0x222, 0x111)
            if pid == 100 and fd == 17:
                return ("connected", (0, 0), 0x111, 0x222)
            if pid == 100 and fd == 15:
                return ("listener", (0, 0), 0xAAA, 0)
            return ("error", None, 0, 0)

        with mock.patch.object(reaper.platform, "system", return_value="Darwin"), mock.patch.object(
            reaper.os, "lstat", return_value=self._fake_sock_stat(501)
        ), mock.patch.object(reaper, "find_lsof", return_value="/usr/sbin/lsof"), mock.patch.object(
            reaper, "_inspect_macos_unix_stream_fd", side_effect=fake_inspect_reaper
        ):
            with mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_only_reaper):
                self.assertEqual(
                    reaper.check_socket_idle(sock, 100, 501, tree_pids={100}, reaper_sock=fake_reaper_sock), "idle"
                )
            with mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_with_extra_client):
                self.assertEqual(
                    reaper.check_socket_idle(sock, 100, 501, tree_pids={100}, reaper_sock=fake_reaper_sock), "busy"
                )


class TestLinuxSsSocketCheck(unittest.TestCase):
    def _fake_sock_stat(self, uid=1000):
        return os.stat_result((stat.S_IFSOCK | 0o600, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    def test_idle_busy_and_unknown_states(self):
        sock = "/tmp/cxc-1/broker.sock"
        listen_idle = f"u_str 0 511 {sock} 12345 * 0 users:((\"node\",pid=200,fd=18))\n".encode("utf-8")
        listen_shared = f"u_str 0 511 {sock} 12345 * 0 users:((\"node\",pid=200,fd=18),(\"other\",pid=201,fd=9))\n".encode("utf-8")
        listen_queued = f"u_str 1 511 {sock} 12345 * 0 users:((\"node\",pid=200,fd=18))\n".encode("utf-8")
        conn_empty = b"Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        conn_active = f"u_str ESTAB 0 0 {sock} 12346 * 12347 users:((\"node\",pid=200,fd=19))\n".encode("utf-8")
        conn_backup = f"u_str ESTAB 0 0 {sock}.backup 12348 * 12349 users:((\"node\",pid=201,fd=19))\n".encode("utf-8")

        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper.os, "lstat", return_value=self._fake_sock_stat(1000)
        ), mock.patch.object(reaper.shutil, "which", return_value="/usr/bin/ss"), mock.patch.object(
            reaper, "_verify_linux_broker_socket_fds", return_value="idle"
        ):
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_empty]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "idle")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_shared, conn_empty]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "busy")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_backup]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "idle")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_queued, conn_empty]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "busy")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_active]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "busy")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_empty]):
                self.assertEqual(reaper.check_socket_idle(sock, 999, 1000), "busy")

    def test_reaper_sock_exclusion_linux_allows_only_verified_reaper_connection(self):
        sock = "/tmp/cxc-1/broker.sock"
        fake_reaper_sock = mock.MagicMock()
        fake_reaper_sock.fileno.return_value = 7
        my_pid = os.getpid()
        fake_fstat = os.stat_result((stat.S_IFSOCK | 0o600, 99901, 1, 1, 1000, 0, 0, 0, 0, 0))
        listen_idle = f"u_str 0 511 {sock} 12345 * 0 users:((\"node\",pid=200,fd=18))\n".encode("utf-8")
        listen_q1 = f"u_str 1 511 {sock} 12345 * 0 users:((\"node\",pid=200,fd=18))\n".encode("utf-8")
        conn_only_reaper = (
            f"u_str ESTAB 0 0 {sock} 99902 * 99901 users:((\"node\",pid=200,fd=19))\n"
            f"u_str ESTAB 0 0 * 99901 * 99902 users:((\"python3\",pid={my_pid},fd=7))\n"
        ).encode("utf-8")
        conn_with_extra = conn_only_reaper + (
            f"u_str ESTAB 0 0 {sock} 99903 * 99904 users:((\"node\",pid=200,fd=20))\n"
        ).encode("utf-8")
        conn_queued_reaper = (
            f"u_str ESTAB 0 0 * 99901 * 0 users:((\"python3\",pid={my_pid},fd=7))\n"
        ).encode("utf-8")
        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper.os, "lstat", return_value=self._fake_sock_stat(1000)
        ), mock.patch.object(reaper.os, "fstat", return_value=fake_fstat), mock.patch.object(
            reaper.shutil, "which", return_value="/usr/bin/ss"
        ), mock.patch.object(
            reaper, "_verify_linux_broker_socket_fds", return_value="idle"
        ):
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_only_reaper]):
                captured = set()
                self.assertEqual(
                    reaper.check_socket_idle(
                        sock, 200, 1000, reaper_sock=fake_reaper_sock, out_reaper_broker_inos=captured
                    ),
                    "idle",
                )
                self.assertEqual(captured, {99902})
            # After reaper closes its client end, a hung broker holding disconnected acc_ino (pino=0)
            # is still recognized as idle via retired_reaper_inos.
            conn_retired_hung = (
                f"u_str ESTAB 0 0 {sock} 99902 * 0 users:((\"node\",pid=200,fd=19))\n"
            ).encode("utf-8")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_retired_hung]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000, retired_reaper_inos={99902}), "idle")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_q1, conn_only_reaper]):
                # Accepted reaper + 1 more queued client => busy.
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000, reaper_sock=fake_reaper_sock), "busy")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_with_extra]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000, reaper_sock=fake_reaper_sock), "busy")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_q1, conn_queued_reaper]):
                # Unaccepted backlog == 1 must fail closed ('unknown'), never infer identity from queue length.
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000, reaper_sock=fake_reaper_sock), "unknown")
            with mock.patch.object(
                reaper.subprocess, "check_output", side_effect=reaper.subprocess.TimeoutExpired(["ss"], 0.1)
            ):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000, reaper_sock=fake_reaper_sock, timeout=0.1), "unknown")

    def test_handles_socket_paths_with_spaces(self):
        for sock in (
            "/tmp/cxc space dir/broker.sock",
            "/tmp/job 12 /run/cxc-X/broker.sock",
        ):
            listen_idle = f"u_str 0 511 {sock} 22222 * 0 users:((\"node\",pid=200,fd=18))\n".encode("utf-8")
            conn_active = f"u_str ESTAB 0 0 {sock} 22223 * 22224 users:((\"node\",pid=200,fd=19))\n".encode("utf-8")
            conn_empty = b"Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"

            with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
                reaper.os, "lstat", return_value=self._fake_sock_stat(1000)
            ), mock.patch.object(reaper.shutil, "which", return_value="/usr/bin/ss"), mock.patch.object(
                reaper, "_verify_linux_broker_socket_fds", return_value="idle"
            ):
                with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_empty]):
                    self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "idle")
                with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_active]):
                    self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "busy")

    def test_linux_fd_crosscheck_allows_internal_socketpair_and_blocks_unaccounted_fd(self):
        conn_internal = (
            'u_str ESTAB 0 0 * 3001 * 3002 users:(("node",pid=200,fd=19))\n'
            'u_str ESTAB 0 0 * 3002 * 3001 users:(("codex",pid=201,fd=4))\n'
        )
        conn_shared_external = (
            'u_str ESTAB 0 0 * 3001 * 3002 users:(("node",pid=200,fd=19))\n'
            'u_str ESTAB 0 0 * 3002 * 3001 users:(("codex",pid=201,fd=4),("other",pid=999,fd=8))\n'
        )
        with mock.patch.object(reaper.os, "readlink", return_value="net:[4026531992]"):
            # Listener (12345) + internal socketpair (3001 <-> 3002 exclusively held by tree member 201) => idle.
            with mock.patch.object(
                reaper, "_list_linux_socket_inodes", side_effect=lambda p: {200: {12345, 3001}, 201: {3002}}[p]
            ):
                self.assertEqual(
                    reaper._verify_linux_broker_socket_fds(200, {12345}, conn_internal, {200, 201}),
                    "idle",
                )
            # Peer FD also held by external PID 999 outside broker tree => busy.
            with mock.patch.object(
                reaper, "_list_linux_socket_inodes", side_effect=lambda p: {200: {12345, 3001}, 201: {3002}}[p]
            ):
                self.assertEqual(
                    reaper._verify_linux_broker_socket_fds(200, {12345}, conn_shared_external, {200, 201}),
                    "busy",
                )
            # Unaccounted socket FD 9999 (e.g. cross-netns accepted client) => unknown (fail-closed).
            with mock.patch.object(
                reaper, "_list_linux_socket_inodes", side_effect=lambda p: {200: {12345, 9999}, 201: {3002}}[p]
            ):
                self.assertEqual(
                    reaper._verify_linux_broker_socket_fds(200, {12345}, conn_internal, {200, 201}),
                    "unknown",
                )


class TestProtectedCodexDescendant(unittest.TestCase):
    def test_allows_app_server_and_blocks_standalone_codex(self):
        self.assertFalse(reaper.is_protected_codex_argv(["/opt/bin/codex", "app-server"]))
        self.assertFalse(reaper.is_protected_codex_argv(["/opt/bin/codex", "-c", "model=o3", "app-server"]))
        self.assertFalse(reaper.is_protected_codex_argv(["/opt/bin/codex", "app-server", "--listen", "stdio://"]))
        # Separate WebSocket app-server listener must be protected (not the broker's stdio backend!).
        self.assertTrue(
            reaper.is_protected_codex_argv(["/opt/bin/codex", "app-server", "--listen", "ws://127.0.0.1:4500"])
        )
        self.assertFalse(
            reaper.is_protected_codex_argv(
                ["/usr/bin/node", "--no-warnings", "/usr/lib/node_modules/@openai/codex/bin/codex.js", "app-server"]
            )
        )
        self.assertFalse(reaper.is_protected_codex_argv(["/tmp/cua_node/bin/node_repl", "--stdio"]))

        # Standalone exec, interactive TUI, resume, unknown flag, and node wrapper exec must all be protected.
        self.assertTrue(reaper.is_protected_codex_argv(["/opt/bin/codex", "exec", "fix tests"]))
        self.assertTrue(reaper.is_protected_codex_argv(["/opt/bin/codex"]))
        self.assertTrue(reaper.is_protected_codex_argv(["/opt/bin/codex", "--model", "o3"]))
        self.assertTrue(reaper.is_protected_codex_argv(["/opt/bin/codex", "resume", "--last"]))
        self.assertTrue(reaper.is_protected_codex_argv(["/opt/bin/codex", "--mystery-flag", "app-server"]))
        self.assertTrue(
            reaper.is_protected_codex_argv(
                ["/usr/bin/node", "/usr/lib/node_modules/@openai/codex/bin/codex.js", "exec", "audit"]
            )
        )
        # Standalone codex-exec / codex-tui binaries are unconditionally protected.
        self.assertTrue(reaper.is_protected_codex_argv(["/usr/local/bin/codex-exec", "audit"]))
        self.assertTrue(reaper.is_protected_codex_argv(["/usr/local/bin/codex-exec", "app-server"]))
        self.assertTrue(
            reaper.is_protected_codex_argv(["/tmp/alias", "app-server"], exe_path="/opt/bin/codex-exec")
        )

    def test_has_protected_codex_descendant_checks_tree(self):
        edges = [(100, 1, 1000), (101, 100, 1000), (102, 100, 1000)]
        with mock.patch.object(
            reaper,
            "get_process_argv",
            side_effect=lambda p: {101: ["/usr/bin/codex", "app-server"], 102: ["/usr/bin/codex", "exec", "hi"]}[p],
        ), mock.patch.object(reaper, "get_process_exe_path", return_value="/usr/bin/codex"):
            out_pids = set()
            blocked, reason = reaper.has_protected_codex_descendant(
                100, {100, 101}, edges=edges, out_app_server_pids=out_pids
            )
            self.assertFalse(blocked)
            self.assertEqual(reason, "none")
            self.assertEqual(out_pids, {101})

            blocked, reason = reaper.has_protected_codex_descendant(100, {100, 101, 102}, edges=edges)
            self.assertTrue(blocked)
            self.assertEqual(reason, "protected_codex_descendant:102")

        # Worker-spawned or second sibling app-server must be treated as protected,
        # while broker -> node codex.js app-server -> native codex app-server is exempted.
        node_chain_argvs = {
            101: ["/usr/bin/node", "/usr/lib/node_modules/@openai/codex/bin/codex.js", "app-server"],
            102: ["/usr/bin/codex", "app-server"],
            103: ["/usr/bin/codex", "app-server"],
            104: ["/bin/sh", "-c", "sleep 60"],
        }
        node_chain_exes = {
            101: "/usr/bin/node",
            102: "/usr/bin/codex",
            103: "/usr/bin/codex",
            104: "/bin/sh",
        }
        with mock.patch.object(reaper, "get_process_argv", side_effect=lambda p: node_chain_argvs[p]), mock.patch.object(
            reaper, "get_process_exe_path", side_effect=lambda p: node_chain_exes[p]
        ):
            # Valid 2-hop broker -> node wrapper -> native backend chain.
            ok_edges = [(100, 1, 1000), (101, 100, 1000), (102, 101, 1000)]
            allowed = set()
            blocked, reason = reaper.has_protected_codex_descendant(
                100, {100, 101, 102}, edges=ok_edges, out_app_server_pids=allowed
            )
            self.assertFalse(blocked)
            self.assertEqual(allowed, {101, 102})

            # Additional app-server spawned by a worker (104 -> 103) must block.
            worker_edges = ok_edges + [(104, 100, 1000), (103, 104, 1000)]
            blocked, reason = reaper.has_protected_codex_descendant(
                100, {100, 101, 102, 103, 104}, edges=worker_edges
            )
            self.assertTrue(blocked)
            self.assertEqual(reason, "protected_codex_descendant:103")

            # Two direct native app-servers under broker must block.
            two_direct_edges = [(100, 1, 1000), (102, 100, 1000), (103, 100, 1000)]
            blocked, reason = reaper.has_protected_codex_descendant(
                100, {100, 102, 103}, edges=two_direct_edges
            )
            self.assertTrue(blocked)
            self.assertEqual(reason, "protected_codex_descendant:103")

            # Native app-server spawning a child app-server (102 -> 103) must block.
            native_child_edges = [(100, 1, 1000), (102, 100, 1000), (103, 102, 1000)]
            blocked, reason = reaper.has_protected_codex_descendant(
                100, {100, 102, 103}, edges=native_child_edges
            )
            self.assertTrue(blocked)
            self.assertEqual(reason, "protected_codex_descendant:103")

            # Reparented broker backend during escalation remains exempt when in allowed_app_server_pids,
            # while an unauthorized app-server PID still blocks.
            blocked, reason = reaper.has_protected_codex_descendant(
                100, {102}, edges=[(102, 1, 1000)], allowed_app_server_pids=allowed
            )
            self.assertFalse(blocked)
            blocked, reason = reaper.has_protected_codex_descendant(
                100, {102, 103}, edges=[(102, 1, 1000), (103, 1, 1000)], allowed_app_server_pids=allowed
            )
            self.assertTrue(blocked)
            self.assertEqual(reason, "protected_codex_descendant:103")

        # Worker-launched standalone codex-exec binary must block shutdown/escalation.
        with mock.patch.object(
            reaper, "get_process_argv", side_effect=lambda p: {105: ["/usr/local/bin/codex-exec", "--json"]}[p]
        ), mock.patch.object(reaper, "get_process_exe_path", return_value="/usr/local/bin/codex-exec"):
            blocked, reason = reaper.has_protected_codex_descendant(
                100, {100, 105}, edges=[(100, 1, 1000), (105, 100, 1000)]
            )
            self.assertTrue(blocked)
            self.assertEqual(reason, "protected_codex_descendant:105")

    def test_uninspectable_live_descendant_fails_closed(self):
        with mock.patch.object(reaper, "get_process_argv", return_value=None), mock.patch.object(
            reaper, "get_process_exe_path", return_value=None
        ), mock.patch.object(reaper, "is_pid_live", return_value=True), mock.patch.object(
            reaper, "is_zombie", return_value=False
        ):
            blocked, reason = reaper.has_protected_codex_descendant(100, {100, 105})
            self.assertTrue(blocked)
            self.assertEqual(reason, "uninspectable_descendant:105")

        # Readable argv but unreadable exe_path must also fail closed.
        with mock.patch.object(reaper, "get_process_argv", return_value=["renamed-bin"]), mock.patch.object(
            reaper, "get_process_exe_path", return_value=None
        ), mock.patch.object(reaper, "is_pid_live", return_value=True), mock.patch.object(
            reaper, "is_zombie", return_value=False
        ):
            blocked, reason = reaper.has_protected_codex_descendant(100, {100, 106})
            self.assertTrue(blocked)
            self.assertEqual(reason, "uninspectable_descendant:106")


@unittest.skipIf(os.name != "posix", "POSIX uid/O_NOFOLLOW/O_NONBLOCK semantics")
class TestBrokerJsonRetirement(unittest.TestCase):
    def setUp(self):
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        self._sec_roots_patcher = mock.patch.object(reaper, "_secondary_state_roots", return_value=[])
        self._sec_roots_patcher.start()
        self.addCleanup(self._sec_roots_patcher.stop)

    def test_pins_and_neutralizes_exact_matching_record_in_place(self):
        euid = os.geteuid()
        endpoint = "unix:/tmp/cxc-abc/broker.sock"
        with tempfile.TemporaryDirectory() as tmp:
            state_root = os.path.join(tmp, "codex-companion")
            ws_dir = os.path.join(state_root, "repo-deadbeef")
            os.makedirs(ws_dir)
            bj = os.path.join(ws_dir, "broker.json")
            with open(bj, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "pid": 4242,
                        "endpoint": endpoint,
                        "logFile": "/tmp/cxc-abc/broker.log",
                        "pidFile": "/tmp/cxc-abc/broker.pid",
                        "sessionDir": "/tmp/cxc-abc",
                    },
                    f,
                    indent=2,
                )
                f.write("\n")

            # A workspace directory owned by another UID (e.g. root) containing a matching broker.json
            # must NOT be skipped; unreadable/unretirable records must veto shutdown.
            other_uid_ws = os.path.join(state_root, "repo-root-owned")
            os.makedirs(other_uid_ws)
            other_uid_bj = os.path.join(other_uid_ws, "broker.json")
            with open(other_uid_bj, "w", encoding="utf-8") as of:
                json.dump({"pid": 4242, "endpoint": endpoint}, of)
            real_scandir = os.scandir

            class _FakeRootDirEntry:
                def __init__(self, inner):
                    self._inner = inner
                    self.path = inner.path
                    self.name = inner.name

                def is_symlink(self):
                    return self._inner.is_symlink()

                def stat(self, *, follow_symlinks=True):
                    st0 = self._inner.stat(follow_symlinks=follow_symlinks)
                    if self.path == other_uid_ws:
                        return os.stat_result((st0.st_mode, st0.st_ino, st0.st_dev, st0.st_nlink, 0, st0.st_gid, st0.st_size, st0.st_atime, st0.st_mtime, st0.st_ctime))
                    return st0

            class _WrappedScandir:
                def __init__(self, path):
                    self._cm = real_scandir(path)

                def __enter__(self):
                    return [_FakeRootDirEntry(e) for e in self._cm.__enter__()]

                def __exit__(self, *args):
                    return self._cm.__exit__(*args)

            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[]), mock.patch.object(
                reaper.os, "scandir", side_effect=lambda p: _WrappedScandir(p)
            ):
                # Discovery must inspect other_uid_ws and pin BOTH records (not skip the root-owned dir).
                ru_ok, ru_pinned, ru_err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
                self.assertTrue(ru_ok, ru_err)
                try:
                    self.assertEqual(len(ru_pinned), 2)
                finally:
                    reaper.close_pinned_broker_json(ru_pinned)
            os.unlink(other_uid_bj)
            os.rmdir(other_uid_ws)

            # A readable foreign-owned UNRELATED broker.json in a shared secondary fallback root
            # (e.g. another user's record under /tmp/codex-companion) must NOT veto our private broker,
            # while a foreign record matching our PID still vetoes shutdown.
            shared_sec = os.path.join(tmp, "shared-sec-multiuser")
            shared_other_ws = os.path.join(shared_sec, "other-user-ws")
            os.makedirs(shared_other_ws)
            shared_other_bj = os.path.join(shared_other_ws, "broker.json")
            with open(shared_other_bj, "w", encoding="utf-8") as sf:
                json.dump({"pid": 99999, "endpoint": "unix:/tmp/other-user/broker.sock"}, sf)
            real_fstat_sec = os.fstat
            shared_other_ino = os.lstat(shared_other_bj).st_ino

            def fake_foreign_fstat(fd):
                st0 = real_fstat_sec(fd)
                if st0.st_ino == shared_other_ino:
                    return os.stat_result((st0.st_mode, st0.st_ino, st0.st_dev, st0.st_nlink, euid + 1, st0.st_gid, st0.st_size, st0.st_atime, st0.st_mtime, st0.st_ctime))
                return st0

            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[shared_sec]), mock.patch.object(
                reaper.os, "fstat", side_effect=fake_foreign_fstat
            ):
                ok_su, pinned_su, err_su = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
                self.assertTrue(ok_su, err_su)
                self.assertEqual(len(pinned_su), 1)
                reaper.close_pinned_broker_json(pinned_su)
            os.unlink(shared_other_bj)
            os.rmdir(shared_other_ws)
            os.rmdir(shared_sec)

            # A foreign-owned secondary fallback root is skipped ONLY when the kernel actually denies
            # scandir AND os.access confirms non-traversable (so ACL-accessible 0700 dirs are never skipped).
            other_priv_sec = os.path.join(tmp, "other-user-private-sec")
            os.makedirs(other_priv_sec, mode=0o700)
            real_stat = os.stat
            real_scandir2 = os.scandir
            real_access = os.access

            def fake_stat_other_priv(path, *args, **kwargs):
                st0 = real_stat(path, *args, **kwargs)
                if path == os.path.realpath(other_priv_sec):
                    return os.stat_result((stat.S_IFDIR | 0o700, st0.st_ino, st0.st_dev, st0.st_nlink, euid + 1, st0.st_gid, st0.st_size, st0.st_atime, st0.st_mtime, st0.st_ctime))
                return st0

            def fake_scandir_denied(path, *args, **kwargs):
                if path == other_priv_sec:
                    raise PermissionError(errno.EACCES, "Permission denied", path)
                return real_scandir2(path, *args, **kwargs)

            def fake_access_denied(path, mode, *args, **kwargs):
                if path == os.path.realpath(other_priv_sec):
                    return False
                return real_access(path, mode, *args, **kwargs)

            # Case 1: kernel denies scandir and access(X_OK) is False -> skip cleanly.
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[other_priv_sec]), mock.patch.object(
                reaper.os, "stat", side_effect=fake_stat_other_priv
            ), mock.patch.object(reaper.os, "scandir", side_effect=fake_scandir_denied), mock.patch.object(
                reaper.os, "access", side_effect=fake_access_denied
            ):
                op_ok, op_pinned, op_err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
                self.assertTrue(op_ok, op_err)
                reaper.close_pinned_broker_json(op_pinned)

            # Case 2: foreign 0700 dir IS accessible (e.g. macOS ACL) and contains a matching record -> must NOT skip!
            acl_ws = os.path.join(other_priv_sec, "repo-acl")
            os.makedirs(acl_ws)
            acl_bj = os.path.join(acl_ws, "broker.json")
            with open(acl_bj, "w", encoding="utf-8") as af:
                json.dump({"pid": 4242, "endpoint": endpoint}, af)
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[other_priv_sec]), mock.patch.object(
                reaper.os, "stat", side_effect=fake_stat_other_priv
            ):
                acl_ok, acl_pinned, acl_err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
                # Directory chain check rejects foreign-owned dir OR pins it — never silently skips!
                self.assertTrue(not acl_ok or len(acl_pinned) == 2, (acl_ok, len(acl_pinned), acl_err))
                reaper.close_pinned_broker_json(acl_pinned)
            os.unlink(acl_bj)
            os.rmdir(acl_ws)
            os.rmdir(other_priv_sec)

            # An inaccessible secondary state root (EACCES/EIO) must abort discovery, not be skipped as missing.
            inacc_sec = os.path.join(tmp, "inaccessible-sec-root")
            os.makedirs(inacc_sec)
            real_lstat = os.lstat

            def fail_lstat_sec(path, *args, **kwargs):
                if path == inacc_sec:
                    raise PermissionError(errno.EACCES, "Permission denied", path)
                return real_lstat(path, *args, **kwargs)

            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[inacc_sec]), mock.patch.object(
                reaper.os, "lstat", side_effect=fail_lstat_sec
            ):
                inacc_ok, inacc_pinned, inacc_err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
                self.assertFalse(inacc_ok)
                self.assertEqual(inacc_pinned, [])
                self.assertIn("inaccessible_state_root", inacc_err)
            os.rmdir(inacc_sec)

            # A symlinked broker.json in a secondary root must also veto discovery (plugin follows links).
            sec_sym_root = os.path.join(tmp, "sec-sym-codex-companion")
            sec_sym_ws = os.path.join(sec_sym_root, "repo-sym")
            os.makedirs(sec_sym_ws)
            sec_sym_target = os.path.join(tmp, "external-broker.json")
            with open(sec_sym_target, "w", encoding="utf-8") as tf:
                json.dump({"pid": 4242, "endpoint": endpoint}, tf)
            sec_sym_bj = os.path.join(sec_sym_ws, "broker.json")
            os.symlink(sec_sym_target, sec_sym_bj)
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[sec_sym_root]):
                sym_ok, sym_pinned, sym_err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
                self.assertFalse(sym_ok)
                self.assertEqual(sym_pinned, [])
                self.assertIn("unpinnable_broker_json", sym_err)
            os.unlink(sec_sym_bj)
            os.unlink(sec_sym_target)
            os.rmdir(sec_sym_ws)
            os.rmdir(sec_sym_root)

            # A matched record in a secondary root whose writable-FD re-read fails must abort discovery
            # rather than silently leaving that stale PID record unretired.
            sec_root = os.path.join(tmp, "sec-codex-companion")
            sec_ws = os.path.join(sec_root, "repo-sec")
            os.makedirs(sec_ws)
            sec_bj = os.path.join(sec_ws, "broker.json")
            with open(sec_bj, "w", encoding="utf-8") as sf:
                json.dump({"pid": 4242, "endpoint": endpoint, "logFile": "/tmp/cxc-abc/broker.log"}, sf)
            real_inspect = reaper._inspect_regular_json_bytes_from_fd
            sec_st = os.lstat(sec_bj)
            sec_calls = [0]

            def fail_second_read_on_sec(fd, uid, **kwargs):
                st_cur = os.fstat(fd)
                if (st_cur.st_dev, st_cur.st_ino) == (sec_st.st_dev, sec_st.st_ino):
                    sec_calls[0] += 1
                    if sec_calls[0] >= 2:
                        return ("io_error", None, None, None)
                return real_inspect(fd, uid, **kwargs)

            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[sec_root]), mock.patch.object(
                reaper, "_inspect_regular_json_bytes_from_fd", side_effect=fail_second_read_on_sec
            ):
                sec_ok, sec_pinned, sec_err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
                self.assertFalse(sec_ok)
                self.assertEqual(sec_pinned, [])
                self.assertIn("unreadable_pinned_broker_json", sec_err)
            os.unlink(sec_bj)
            os.rmdir(sec_ws)
            os.rmdir(sec_root)

            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[]):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertTrue(ok, err)
            self.assertEqual(len(pinned), 1)
            try:
                path, fd, dev, ino, rec_obj = pinned[0][:5]
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ):
                    # Phase 1: neutralize pid -> null while preserving endpoint and cleanup paths.
                    res1 = reaper.retire_pinned_broker_json_fd(
                        fd, dev, ino, 4242, endpoint, euid, recovery_obj=rec_obj, clear_endpoint=False
                    )
                    self.assertEqual(res1, "retired")
                    with open(bj, "r", encoding="utf-8") as f:
                        phase1 = json.load(f)
                    self.assertIsNone(phase1["pid"])
                    self.assertEqual(phase1["endpoint"], endpoint)
                    self.assertEqual(phase1["sessionDir"], "/tmp/cxc-abc")

                    # Phase 2: finalize endpoint -> null once broker is dead.
                    res2 = reaper.retire_pinned_broker_json_fd(
                        fd, dev, ino, 4242, endpoint, euid, recovery_obj=rec_obj, clear_endpoint=True
                    )
                    self.assertEqual(res2, "retired")
            finally:
                reaper.close_pinned_broker_json(pinned)

            with open(bj, "r", encoding="utf-8") as f:
                retired = json.load(f)
            self.assertIsNone(retired["pid"])
            self.assertIsNone(retired["endpoint"])
            # Phase 2 omits pathname deletion fields so a later teardown can never unlink a replacement's files.
            self.assertNotIn("logFile", retired)
            self.assertNotIn("pidFile", retired)
            self.assertNotIn("sessionDir", retired)
            self.assertEqual(retired["retiredBy"], "codex-broker-reaper")

    def test_unlinked_old_inode_never_touches_replacement_at_live_path(self):
        euid = os.geteuid()
        old_ep = "unix:/tmp/cxc-old/broker.sock"
        new_ep = "unix:/tmp/cxc-new/broker.sock"
        with tempfile.TemporaryDirectory() as tmp:
            state_root = os.path.join(tmp, "codex-companion")
            ws_dir = os.path.join(state_root, "repo-deadbeef")
            os.makedirs(ws_dir)
            bj = os.path.join(ws_dir, "broker.json")
            with open(bj, "w", encoding="utf-8") as f:
                json.dump({"pid": 4242, "endpoint": old_ep}, f, indent=2)
                f.write("\n")

            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TEMP": tmp}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, old_ep, ["node", "broker.mjs", "serve"], euid
                )
            self.assertTrue(ok, err)
            self.assertEqual(len(pinned), 1)
            try:
                # Simulate ensureBrokerSession unlinking old broker.json and creating a replacement inode.
                os.unlink(bj)
                with open(bj, "w", encoding="utf-8") as f:
                    json.dump({"pid": 9999, "endpoint": new_ep}, f, indent=2)

                _, fd, dev, ino, rec_obj = pinned[0][:5]
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ):
                    res = reaper.retire_pinned_broker_json_fd(fd, dev, ino, 4242, old_ep, euid, recovery_obj=rec_obj)
                self.assertEqual(res, "retired")
            finally:
                reaper.close_pinned_broker_json(pinned)

            # Live replacement broker.json at pathname was never moved, unlinked, or modified.
            with open(bj, "r", encoding="utf-8") as f:
                self.assertEqual(json.load(f), {"pid": 9999, "endpoint": new_ep})

    def test_in_place_replacement_on_same_inode_is_skipped(self):
        euid = os.geteuid()
        old_ep = "unix:/tmp/cxc-old/broker.sock"
        new_ep = "unix:/tmp/cxc-new/broker.sock"
        with tempfile.TemporaryDirectory() as tmp:
            state_root = os.path.join(tmp, "codex-companion")
            ws_dir = os.path.join(state_root, "repo-deadbeef")
            os.makedirs(ws_dir)
            bj = os.path.join(ws_dir, "broker.json")
            with open(bj, "w", encoding="utf-8") as f:
                json.dump({"pid": 4242, "endpoint": old_ep}, f, indent=2)
                f.write("\n")

            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMPDIR": tmp}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, old_ep, ["node", "broker.mjs", "serve"], euid
                )
            self.assertTrue(ok, err)
            try:
                with open(bj, "w", encoding="utf-8") as f:
                    json.dump({"pid": 7777, "endpoint": new_ep}, f, indent=2)
                _, fd, dev, ino, rec_obj = pinned[0][:5]
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ):
                    res = reaper.retire_pinned_broker_json_fd(fd, dev, ino, 4242, old_ep, euid, recovery_obj=rec_obj)
                self.assertEqual(res, "replaced_skipped")
            finally:
                reaper.close_pinned_broker_json(pinned)

            with open(bj, "r", encoding="utf-8") as f:
                self.assertEqual(json.load(f), {"pid": 7777, "endpoint": new_ep})

    def test_rejects_symlink_fifo_and_unreadable_env_in_primary_root(self):
        euid = os.geteuid()
        endpoint = "unix:/tmp/cxc-abc/broker.sock"
        with tempfile.TemporaryDirectory() as tmp:
            state_root = os.path.join(tmp, "codex-companion")
            ws_sym = os.path.join(state_root, "ws-sym")
            os.makedirs(ws_sym)
            target = os.path.join(tmp, "real.json")
            with open(target, "w", encoding="utf-8") as f:
                json.dump({"pid": 4242, "endpoint": endpoint}, f)
            os.symlink(target, os.path.join(ws_sym, "broker.json"))

            # Symlinked broker.json in primary root must abort apply fail-closed (target untouched).
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMPDIR": tmp}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertEqual(pinned, [])
            self.assertIn("unpinnable_broker_json", err)
            self.assertTrue(os.path.exists(target))

            # FIFO broker.json must not hang and must fail closed.
            os.unlink(os.path.join(ws_sym, "broker.json"))
            os.mkfifo(os.path.join(ws_sym, "broker.json"))
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMPDIR": tmp}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertIn("unpinnable_broker_json", err)

            # Unreadable broker env fails closed.
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value=None
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertEqual(err, "unreadable_broker_env")

            # Relative CLAUDE_PLUGIN_DATA or TMPDIR fails closed.
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"CLAUDE_PLUGIN_DATA": ".relative-data"}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertTrue(err.startswith("relative_state_root:"))

            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": "rel-tmp"}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertTrue(err.startswith("relative_tmpdir:"))

            # Different mount namespace fails closed.
            with mock.patch.object(
                reaper, "_verify_linux_same_fs_view", return_value=(False, "different_mount_namespace")
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertEqual(err, "different_mount_namespace")

            # Missing primary state root (e.g. unmounted volume) fails closed.
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"CLAUDE_PLUGIN_DATA": os.path.join(tmp, "unmounted")}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertTrue(err.startswith("missing_primary_state_root:"))

            # Empty existing primary state root (e.g. unmounted mountpoint dir) fails closed.
            empty_data = os.path.join(tmp, "empty-plugin-data")
            os.makedirs(os.path.join(empty_data, "state"))
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"CLAUDE_PLUGIN_DATA": empty_data}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertEqual(err, "no_matching_primary_broker_json")

    def test_unreadable_primary_broker_json_and_pending_reconcile_namespace_guard(self):
        euid = os.geteuid()
        endpoint = "unix:/tmp/cxc-pend/broker.sock"
        sample_sk = (1000, 0) if platform.system() == "Darwin" else 999
        with tempfile.TemporaryDirectory() as tmp:
            state_root = os.path.join(tmp, "codex-companion")
            ws_dir = os.path.join(state_root, "ws-unreadable")
            os.makedirs(ws_dir)
            bj = os.path.join(ws_dir, "broker.json")
            with open(bj, "w", encoding="utf-8") as f:
                f.write("{corrupt-json")
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMPDIR": tmp}
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
            self.assertFalse(ok)
            self.assertIn("unpinnable_broker_json", err)

            # Write valid primary record first (isolating from corrupt fixture above) before conflict check.
            orig_bytes = (
                json.dumps({"pid": 4242, "endpoint": endpoint, "sessionDir": "/tmp/cxc-pend"}, indent=2) + "\n"
            ).encode("utf-8")
            with open(bj, "wb") as f:
                f.write(orig_bytes)

            # Conflicting workspace record naming same PID with different endpoint must veto discovery.
            other_ws = os.path.join(state_root, "ws-conflict")
            os.makedirs(other_ws, exist_ok=True)
            with open(os.path.join(other_ws, "broker.json"), "w", encoding="utf-8") as f:
                json.dump({"pid": 4242, "endpoint": "unix:/tmp/other/broker.sock"}, f)
            with mock.patch.object(reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")), mock.patch.object(
                reaper, "get_process_env", return_value={"TMPDIR": tmp}
            ), mock.patch.object(reaper, "_secondary_state_roots", return_value=[]):
                conf_ok, conf_pinned, conf_err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "broker.mjs", "serve"], euid
                )
                self.assertFalse(conf_ok)
                self.assertEqual(conf_pinned, [])
                self.assertIn("conflicting_pid_record", conf_err)
            os.unlink(os.path.join(other_ws, "broker.json"))
            os.rmdir(other_ws)

            # Valid record: test locked pending journal, namespace scoping, and reconciliation.
            st = os.lstat(bj)
            rec_obj = {"pid": None, "endpoint": None, "retiredBy": "codex-broker-reaper"}
            p1_obj = reaper._build_retired_broker_json_obj(
                {"pid": 4242, "endpoint": endpoint, "sessionDir": "/tmp/cxc-pend"}, keep_endpoint=endpoint
            )
            p1_bytes = reaper._encode_fitted_broker_json(p1_obj, len(orig_bytes))
            p2_bytes = reaper._encode_fitted_broker_json(rec_obj, len(orig_bytes))
            state_dir = os.path.join(tmp, "reaper-state")
            with mock.patch.object(reaper, "_account_state_dir", return_value=state_dir):
                # Relative or noncanonical ('..') unix: socket paths must be rejected before journaling.
                self.assertFalse(reaper._is_valid_broker_endpoint("unix:/tmp/a/../broker.sock"))
                rel_ok, _, rel_err = reaper.record_pending_retirements(
                    [(bj, -1, st.st_dev, st.st_ino, rec_obj, orig_bytes, p1_bytes, p2_bytes)],
                    4242,
                    sample_sk,
                    "unix:broker.sock",
                    euid,
                )
                self.assertFalse(rel_ok)
                self.assertEqual(rel_err, "invalid_broker_endpoint")
                self.assertNotIn("hostname", reaper.get_process_namespace_context())

                rec_ok, added, rec_err = reaper.record_pending_retirements(
                    [(bj, -1, st.st_dev, st.st_ino, rec_obj, orig_bytes, p1_bytes, p2_bytes)],
                    4242,
                    sample_sk,
                    endpoint,
                    euid,
                )
                self.assertTrue(rec_ok, rec_err)
                self.assertEqual(len(added), 1)
                # Retry with reformatted source bytes (different layout/length) must fail closed.
                reformatted = (
                    json.dumps({"pid": 4242, "endpoint": endpoint, "sessionDir": "/tmp/cxc-pend"}, indent=4) + "\n"
                ).encode("utf-8")
                rp1 = reaper._encode_fitted_broker_json(p1_obj, len(reformatted))
                rp2 = reaper._encode_fitted_broker_json(rec_obj, len(reformatted))
                retry_ok, _, retry_err = reaper.record_pending_retirements(
                    [(bj, -1, st.st_dev, st.st_ino, rec_obj, reformatted, rp1, rp2)],
                    4242,
                    sample_sk,
                    endpoint,
                    euid,
                )
                self.assertFalse(retry_ok)
                self.assertIn("existing_pending_entry_invalid_or_stale", retry_err)
                # Different PID namespace must NOT reconcile host record.
                with mock.patch.object(
                    reaper,
                    "get_process_namespace_context",
                    return_value={
                        "system": "Linux",
                        "machine_id": "other-container-mid",
                        "boot_id": "other-boot",
                        "pid_ns": "pid:[999]",
                        "mnt_ns": "mnt:[888]",
                        "time_ns": "time:[777]",
                        "root_dev_ino": [999, 888],
                    },
                ), mock.patch.object(reaper, "classify_member_state", return_value="gone"):
                    retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual((retired, pending, errs), (0, 1, []))
                # Different machine_id (shared home across hosts) must NOT trigger prior-boot error!
                cur_ctx = reaper.get_process_namespace_context()
                if cur_ctx.get("boot_id") is not None and cur_ctx.get("machine_id"):
                    other_host_ctx = dict(
                        cur_ctx, machine_id="other-machine-id", boot_id="00000000-0000-0000-0000-000000000000"
                    )
                    with mock.patch.object(reaper, "get_process_namespace_context", return_value=other_host_ctx):
                        retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                        self.assertEqual((retired, pending, errs), (0, 1, []))
                    # Same machine_id with different boot_id (even if root_dev_ino changed) MUST surface prior-boot error.
                    prior_boot_ctx = dict(
                        cur_ctx, boot_id="00000000-0000-0000-0000-000000000000", root_dev_ino=[99999, 2]
                    )
                    with mock.patch.object(reaper, "get_process_namespace_context", return_value=prior_boot_ctx):
                        retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                        self.assertEqual((retired, pending), (0, 1))
                        self.assertTrue(any("prior_boot_unresolved_retirement" in e for e in errs))
                        retryable, prior_paths, count_errs = reaper.count_pending_retirements_for_context(euid)
                        self.assertEqual((retryable, prior_paths, count_errs), (0, [bj], []))
                # Same namespace, broker still alive => stays pending.
                with mock.patch.object(reaper, "classify_member_state", return_value="alive_same"):
                    retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual((retired, pending, errs), (0, 1, []))
                # In-place edit changing cleanup paths (e.g. logFile) with pid: null must be rejected by replay!
                edited_bytes = json.dumps(
                    {"pid": None, "endpoint": endpoint, "sessionDir": "/tmp/cxc-new-path"}
                ).encode("utf-8")
                with open(bj, "wb") as f:
                    f.write(edited_bytes)
                with mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                    retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual((retired, pending), (0, 1))
                    self.assertTrue(any("retire_source_bytes_changed" in e for e in errs))
                with open(bj, "r", encoding="utf-8") as f:
                    self.assertEqual(json.load(f)["sessionDir"], "/tmp/cxc-new-path")
                # Restore journaled bytes: broker dead, zero Claude sessions => retired!
                with open(bj, "wb") as f:
                    f.write(orig_bytes)
                with mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                    retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual((retired, pending, errs), (1, 0, []))

                # Already-written (un-fsynced) exact Phase-2 image on pinned inode must call fsync before clearing.
                with open(bj, "wb") as f:
                    f.write(p2_bytes)
                st_p2 = os.lstat(bj)
                rec_ok, _, rec_err = reaper.record_pending_retirements(
                    [(bj, -1, st_p2.st_dev, st_p2.st_ino, rec_obj, orig_bytes, p1_bytes, p2_bytes)],
                    4242,
                    sample_sk,
                    endpoint,
                    euid,
                )
                self.assertTrue(rec_ok, rec_err)
                real_durable = reaper._durable_fsync

                def fail_reg_fsync(fdesc):
                    if stat.S_ISREG(os.fstat(fdesc).st_mode):
                        raise OSError("EIO")
                    real_durable(fdesc)

                with mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")), mock.patch.object(
                    reaper, "_durable_fsync", side_effect=fail_reg_fsync
                ):
                    retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual((retired, pending), (0, 1))
                    self.assertTrue(any("retire_write_failed" in e for e in errs))
                with mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                    retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual((retired, pending, errs), (1, 0, []))

                # Atomic replacement at live pathname that STILL names dead PID must retain recovery error!
                # Hold an open FD to the original inode so ext4/tmpfs cannot recycle st_old.st_ino
                # into bj_copy across repeated os.replace() calls.
                with open(bj, "wb") as f:
                    f.write(orig_bytes)
                st_old = os.lstat(bj)
                orig_hold_fd = os.open(bj, os.O_RDONLY)
                try:
                    rec_ok, _, rec_err = reaper.record_pending_retirements(
                        [(bj, -1, st_old.st_dev, st_old.st_ino, rec_obj, orig_bytes, p1_bytes, p2_bytes)],
                        4242,
                        sample_sk,
                        endpoint,
                        euid,
                    )
                    self.assertTrue(rec_ok, rec_err)
                    bj_copy = os.path.join(os.path.dirname(bj), "broker.json.copy")
                    with open(bj_copy, "wb") as f:
                        f.write(orig_bytes)
                    os.replace(bj_copy, bj)  # new inode, still contains dead PID 4242
                    with mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                        reaper, "list_all_process_edges", return_value=([], False)
                    ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                        retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                        self.assertEqual((retired, pending), (0, 1))
                        self.assertTrue(any("replacement_still_names_dead_pid:4242" in e for e in errs))
                    # Atomic replacement with float PID (4242.0) or old Phase-1 endpoint must also retain intent!
                    with open(bj_copy, "w", encoding="utf-8") as f:
                        f.write('{"pid":4242.0,"endpoint":"unix:/tmp/other.sock"}\n')
                    os.replace(bj_copy, bj)
                    with mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                        reaper, "list_all_process_edges", return_value=([], False)
                    ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                        retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                        self.assertEqual((retired, pending), (0, 1))
                        self.assertTrue(any("replacement_still_names_dead_pid:4242" in e for e in errs))
                    with open(bj_copy, "wb") as f:
                        f.write(p1_bytes)
                    os.replace(bj_copy, bj)
                    with mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                        reaper, "list_all_process_edges", return_value=([], False)
                    ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                        retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                        self.assertEqual((retired, pending), (0, 1))
                        self.assertTrue(any("replacement_still_names_old_endpoint:" in e for e in errs))
                finally:
                    os.close(orig_hold_fd)
                # Restore neutralized record to verify clean end state.
                with open(bj, "wb") as f:
                    f.write(p2_bytes)
            with open(bj, "r", encoding="utf-8") as f:
                rec = json.load(f)
            self.assertIsNone(rec["pid"])
            self.assertIsNone(rec["endpoint"])
            self.assertNotIn("sessionDir", rec)

    def test_ambiguous_empty_record_fails_closed_and_malformed_journal_entries_rejected(self):
        euid = os.geteuid()
        endpoint = "unix:/tmp/cxc-rec/broker.sock"
        sample_sk = (1000, 0) if platform.system() == "Darwin" else 999
        with tempfile.TemporaryDirectory() as tmp:
            bj = os.path.join(tmp, "broker.json")
            # Deeply nested JSON below MAX_BROKER_JSON_BYTES must return invalid_json (never raise RecursionError).
            deep_path = os.path.join(tmp, "deep.json")
            with open(deep_path, "w", encoding="utf-8") as f:
                f.write("[" * 2000 + "]" * 2000)
            st_deep, data_deep, _ = reaper._inspect_regular_json_nofollow(deep_path, euid)
            self.assertEqual(st_deep, "invalid_json")
            self.assertIsNone(data_deep)

            # Ambiguous empty file must fail closed (never infer interrupted write on replay).
            with open(bj, "wb") as f:
                f.write(b"")
            st = os.lstat(bj)
            rec_obj = {"pid": None, "endpoint": None, "retiredBy": "codex-broker-reaper"}
            fd = os.open(bj, os.O_RDWR)
            try:
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ):
                    res = reaper.retire_pinned_broker_json_fd(
                        fd, st.st_dev, st.st_ino, 4242, endpoint, euid, recovery_obj=rec_obj
                    )
                self.assertEqual(res, "retire_invalid_record")
            finally:
                os.close(fd)

            # Verified torn phase-1 write followed by phase-2 completes phase-1 BEFORE phase-2 (no 3-way split).
            orig_bytes = (json.dumps({"pid": 4242, "endpoint": endpoint, "sessionDir": "/tmp/cxc-rec"}, indent=2) + "\n").encode("utf-8")
            p1_obj = reaper._build_retired_broker_json_obj(
                {"pid": 4242, "endpoint": endpoint, "sessionDir": "/tmp/cxc-rec"}, keep_endpoint=endpoint
            )
            p1_bytes = reaper._encode_fitted_broker_json(p1_obj, len(orig_bytes))
            p2_bytes = reaper._encode_fitted_broker_json(rec_obj, len(orig_bytes))
            self.assertIsNotNone(p1_bytes)
            self.assertIsNotNone(p2_bytes)
            torn_bytes = p1_bytes[:15] + orig_bytes[15:]
            with open(bj, "wb") as f:
                f.write(torn_bytes)
            st_torn = os.lstat(bj)
            fd = os.open(bj, os.O_RDWR)
            fsync_snapshots = []
            real_fsync = reaper._durable_fsync

            def record_fsync(fdesc):
                real_fsync(fdesc)
                fsync_snapshots.append(reaper._read_raw_fd_bytes(fdesc))

            try:
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ), mock.patch.object(reaper, "_durable_fsync", side_effect=record_fsync):
                    res = reaper.retire_pinned_broker_json_fd(
                        fd,
                        st_torn.st_dev,
                        st_torn.st_ino,
                        4242,
                        endpoint,
                        euid,
                        recovery_obj=rec_obj,
                        clear_endpoint=True,
                        torn_transitions=[(orig_bytes, p1_bytes), (p1_bytes, p2_bytes)],
                    )
                self.assertEqual(res, "retired")
                # Must have fsynced complete Phase 1 BEFORE writing and fsyncing Phase 2!
                self.assertEqual(fsync_snapshots, [p1_bytes, p2_bytes])
            finally:
                os.close(fd)
            with open(bj, "r", encoding="utf-8") as f:
                final_rec = json.load(f)
            self.assertIsNone(final_rec["pid"])
            self.assertIsNone(final_rec["endpoint"])
            self.assertNotIn("sessionDir", final_rec)

            # Torn Phase-1 repair while broker is still alive (clear_endpoint=False) must restore exact
            # journaled p1_bytes (preserving sessionDir/endpoint) so a second --apply can proceed cleanly!
            with open(bj, "wb") as f:
                f.write(torn_bytes)
            st_torn2 = os.lstat(bj)
            fd2 = os.open(bj, os.O_RDWR)
            try:
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ):
                    res_p1 = reaper.retire_pinned_broker_json_fd(
                        fd2,
                        st_torn2.st_dev,
                        st_torn2.st_ino,
                        4242,
                        endpoint,
                        euid,
                        recovery_obj=rec_obj,
                        clear_endpoint=False,
                        torn_transitions=[(orig_bytes, p1_bytes)],
                        expected_source_bytes=(orig_bytes, p1_bytes),
                    )
                self.assertEqual(res_p1, "retired")
            finally:
                os.close(fd2)
            with open(bj, "rb") as f:
                repaired_raw = f.read()
            self.assertEqual(repaired_raw, p1_bytes)
            repaired_obj = json.loads(repaired_raw.decode("utf-8"))
            self.assertIsNone(repaired_obj["pid"])
            self.assertEqual(repaired_obj["endpoint"], endpoint)
            self.assertEqual(repaired_obj["sessionDir"], "/tmp/cxc-rec")

            # Damaged retired_payload containing stale deletion path OR mismatched entry pid must fail validation.
            damaged_entry = {
                "pid": 4242,
                "endpoint": endpoint,
                "orig_b64": base64.b64encode(orig_bytes).decode("ascii"),
                "phase1_b64": base64.b64encode(p1_bytes).decode("ascii"),
                "phase2_b64": base64.b64encode(p2_bytes).decode("ascii"),
                "retired_payload": {"sessionDir": "/tmp/cxc-rec", "pid": None, "endpoint": None, "retiredBy": "codex-broker-reaper"},
            }
            self.assertIsNone(reaper._decode_pending_images(damaged_entry))
            mismatched_pid_entry = dict(damaged_entry, pid=9999, retired_payload=rec_obj)
            self.assertIsNone(reaper._decode_pending_images(mismatched_pid_entry))

            # Record with float JSON spelling (4242.0) must match broker PID 4242 in discovery/phase checks.
            self.assertTrue(reaper._broker_json_matches_phase({"pid": 4242.0, "endpoint": endpoint}, 4242, endpoint))

            # Verify --pid-file guard rejects a replaced pid file naming a different PID.
            with tempfile.TemporaryDirectory() as tmp_pf:
                pf = os.path.join(tmp_pf, "broker.pid")
                with open(pf, "w", encoding="utf-8") as f:
                    f.write("9999\n")
                ok_pf, err_pf = reaper._verify_pid_file_safe(
                    ["node", "broker.mjs", "serve", "--pid-file", pf],
                    [("/tmp/ws/broker.json", -1, 1, 2, {"pidFile": pf})],
                    4242,
                    euid,
                )
                self.assertFalse(ok_pf)
                self.assertEqual(err_pf, "pid_file_pid_mismatch")
                with open(pf, "w", encoding="utf-8") as f:
                    f.write("4242\n")
                ok_pf2, err_pf2 = reaper._verify_pid_file_safe(
                    ["node", "broker.mjs", "serve", "--pid-file", pf],
                    [("/tmp/ws/broker.json", -1, 1, 2, {"pidFile": pf})],
                    4242,
                    euid,
                )
                self.assertTrue(ok_pf2, err_pf2)
                # Duplicate --pid-file or single-dash -pid-file must be rejected as ambiguous/noncanonical.
                ok_dup, err_dup = reaper._verify_pid_file_safe(
                    ["node", "broker.mjs", "serve", "--pid-file", pf, "--pid-file", "/tmp/other.pid"],
                    [("/tmp/ws/broker.json", -1, 1, 2, {"pidFile": pf})],
                    4242,
                    euid,
                )
                self.assertFalse(ok_dup)
                self.assertIn("duplicate_flag", err_dup)
                ok_sd, err_sd = reaper._verify_pid_file_safe(
                    ["node", "broker.mjs", "serve", "-pid-file", pf],
                    [("/tmp/ws/broker.json", -1, 1, 2, {"pidFile": pf})],
                    4242,
                    euid,
                )
                self.assertFalse(ok_sd)
                self.assertIn("noncanonical_flag", err_sd)
                # --cwd -- followed by --pid-file must be parsed in one pass (never hide --pid-file!).
                ok_dd, err_dd = reaper._verify_pid_file_safe(
                    ["node", "broker.mjs", "serve", "--cwd", "--", "--pid-file", os.path.join(tmp_pf, "other.pid")],
                    [("/tmp/ws/broker.json", -1, 1, 2, {"pidFile": pf})],
                    4242,
                    euid,
                )
                self.assertFalse(ok_dd)
                self.assertIn("pid_file_mismatch", err_dd)
                # Shared world-writable /tmp directly as parent dir of --pid-file must be rejected!
                ok_tmp, err_tmp = reaper._verify_pid_file_safe(
                    ["node", "broker.mjs", "serve", "--pid-file", "/tmp/other.pid"],
                    [("/tmp/ws/broker.json", -1, 1, 2, {"pidFile": "/tmp/other.pid"})],
                    4242,
                    euid,
                )
                self.assertFalse(ok_tmp)
                self.assertIn("unsafe_dir_chain", err_tmp)
                # Noncanonical .. path in --pid-file or inline '=' value must be rejected.
                ok_nc, err_nc = reaper._verify_pid_file_safe(
                    ["node", "broker.mjs", "serve", "--pid-file", os.path.join(tmp_pf, "sub", "..", "broker.pid")],
                    [("/tmp/ws/broker.json", -1, 1, 2, {"pidFile": pf})],
                    4242,
                    euid,
                )
                self.assertFalse(ok_nc)
                self.assertIn("noncanonical_pid_file_path", err_nc)
                ok_eq, err_eq = reaper._verify_pid_file_safe(
                    ["node", "broker.mjs", "serve", f"--pid-file={tmp_pf}/a=b.pid"],
                    [("/tmp/ws/broker.json", -1, 1, 2, {"pidFile": pf})],
                    4242,
                    euid,
                )
                self.assertFalse(ok_eq)
                self.assertIn("ambiguous_inline_value", err_eq)

            # macOS durability barrier must invoke fcntl(fd, F_FULLFSYNC).
            with mock.patch.object(reaper.platform, "system", return_value="Darwin"), mock.patch.object(
                reaper.fcntl, "fcntl"
            ) as fcntl_mock:
                reaper._durable_fsync(42)
                fcntl_mock.assert_called_once_with(
                    42, getattr(reaper.fcntl, "F_FULLFSYNC", reaper.MACOS_F_FULLFSYNC)
                )

            # Malformed start_key and unhashable path: [] in pending journal must report schema errors without TypeError.
            jdir = os.path.join(tmp, "reaper-state")
            os.makedirs(jdir)
            with open(os.path.join(jdir, "pending-retirements.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "pending": [
                            {
                                "pid": 4242,
                                "start_key": "malformed",
                                "endpoint": endpoint,
                                "path": bj,
                                "dev": st.st_dev,
                                "ino": st.st_ino,
                                "context": reaper.get_process_namespace_context(),
                                "retired_payload": rec_obj,
                            },
                            {
                                "pid": 4243,
                                "start_key": 1,
                                "endpoint": endpoint,
                                "path": [],
                                "dev": 1,
                                "ino": 2,
                                "context": reaper.get_process_namespace_context(),
                            },
                        ]
                    },
                    f,
                )
            with mock.patch.object(reaper, "_account_state_dir", return_value=jdir):
                retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                self.assertEqual((retired, pending), (0, 2))
                self.assertEqual(len(errs), 2)
                ok, added, reason = reaper.record_pending_retirements(
                    [(bj, -1, st.st_dev, st.st_ino, rec_obj)], 4244, sample_sk, endpoint, euid
                )
                self.assertFalse(ok)
                self.assertEqual(reason, "pending_journal_invalid_entry_schema")

    def test_corrupt_pending_journal_propagates_error_and_is_not_overwritten(self):
        euid = os.geteuid()
        sample_sk = (1000, 0) if platform.system() == "Darwin" else 1
        with tempfile.TemporaryDirectory() as tmp:
            jdir = os.path.join(tmp, "reaper-state")
            os.makedirs(jdir)
            jpath = os.path.join(jdir, "pending-retirements.json")
            with open(jpath, "w", encoding="utf-8") as f:
                f.write("{corrupt")
            with mock.patch.object(reaper, "_account_state_dir", return_value=jdir):
                ok, added, reason = reaper.record_pending_retirements(
                    [("/tmp/a/broker.json", -1, 1, 2)], 10, sample_sk, "unix:/x", euid
                )
                self.assertFalse(ok)
                self.assertEqual(added, set())
                self.assertIn("pending_journal_", reason)
                retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                self.assertEqual((retired, pending), (0, 0))
                self.assertTrue(len(errs) == 1 and "pending_journal_" in errs[0])
            with open(jpath, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "{corrupt")

    def test_non_utf8_workspace_path_skips_direct_hash_cleanly(self):
        self.assertIsNone(reaper.resolve_plugin_state_dir("/tmp/bad\udcffname", "/tmp/state"))

    def test_retire_reports_read_error_and_requires_flock(self):
        with mock.patch.object(reaper, "fcntl", None):
            res = reaper.retire_pinned_broker_json_fd(5, 1, 2, 4242, "unix:/tmp/b.sock", os.geteuid())
            self.assertEqual(res, "retire_lock_unavailable")
        with mock.patch.object(reaper.fcntl, "flock"), mock.patch.object(
            reaper, "list_all_process_edges", return_value=([], False)
        ), mock.patch.object(
            reaper, "has_live_claude_session", return_value=(False, "none")
        ), mock.patch.object(
            reaper.os, "fstat", side_effect=OSError("EIO")
        ):
            res = reaper.retire_pinned_broker_json_fd(5, 1, 2, 4242, "unix:/tmp/b.sock", os.geteuid())
            self.assertEqual(res, "retire_read_failed")

    def test_lone_surrogate_in_cleanup_path_serializes_cleanly(self):
        obj = {"sessionDir": "/tmp/bad\udc80dir", "pid": None, "endpoint": None}
        encoded = reaper._encode_retired_broker_json(obj)
        self.assertIsNotNone(encoded)
        self.assertEqual(json.loads(encoded.decode("utf-8"))["sessionDir"], "/tmp/bad\udc80dir")

    def test_retire_aborts_without_modifying_when_payload_exceeds_file_size(self):
        euid = os.geteuid()
        endpoint = "unix:/tmp/a"
        with tempfile.TemporaryDirectory() as tmp:
            bj = os.path.join(tmp, "broker.json")
            # Ultra-compact JSON where replacing 1-digit pid with null would grow file size.
            orig = '{"pid":9,"endpoint":"unix:/tmp/a"}'
            with open(bj, "w", encoding="utf-8") as f:
                f.write(orig)
            st = os.lstat(bj)
            fd = os.open(bj, os.O_RDWR)
            try:
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ):
                    res = reaper.retire_pinned_broker_json_fd(
                        fd, st.st_dev, st.st_ino, 9, endpoint, euid, clear_endpoint=False
                    )
                self.assertEqual(res, "retire_payload_too_large")
            finally:
                os.close(fd)
            with open(bj, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), orig)


@unittest.skipIf(os.name != "posix" or not hasattr(socket, "AF_UNIX"), "POSIX AF_UNIX required")
class TestVerifiedBrokerShutdownRpc(unittest.TestCase):
    def test_sends_shutdown_and_validates_ack_after_peer_verification(self):
        euid = os.geteuid()
        my_pid = os.getpid()
        start_key = (12345, 0)
        received = []

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "broker.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(1)

            def serve_once():
                conn, _ = srv.accept()
                try:
                    data = conn.recv(4096)
                    received.append(data)
                    conn.sendall(b'{"id":1,"result":{}}\n')
                finally:
                    conn.close()
                    srv.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()

            with mock.patch.object(reaper, "get_proc_info", return_value=(euid, 1, start_key, 20000, 0)):
                ok, delivered, reason = reaper.send_verified_broker_shutdown(sock_path, my_pid, start_key, euid, timeout=3.0)
            t.join(timeout=3.0)
            self.assertTrue(ok, reason)
            self.assertTrue(delivered)
            self.assertEqual(reason, "acked")
            self.assertEqual(json.loads(received[0].decode("utf-8")), {"id": 1, "method": "broker/shutdown", "params": {}})

    def test_aborts_before_write_on_peer_mismatch(self):
        euid = os.geteuid()
        received = []

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "broker.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(1)

            def serve_once():
                conn, _ = srv.accept()
                try:
                    conn.settimeout(1.0)
                    received.append(conn.recv(4096))
                finally:
                    conn.close()
                    srv.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()

            wrong_pid = os.getpid() + 999999
            ok, delivered, reason = reaper.send_verified_broker_shutdown(sock_path, wrong_pid, (1, 0), euid, timeout=2.0)
            t.join(timeout=3.0)
            self.assertFalse(ok)
            self.assertFalse(delivered)
            self.assertTrue(reason.startswith("peer_mismatch:"), reason)
            self.assertEqual(received, [b""])

    def test_rejects_json_rpc_error_reply(self):
        euid = os.geteuid()
        my_pid = os.getpid()
        start_key = (12345, 0)

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "broker.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(1)

            def serve_once():
                conn, _ = srv.accept()
                try:
                    conn.recv(4096)
                    conn.sendall(b'{"id":1,"error":{"code":-32000,"message":"busy"}}\n')
                finally:
                    conn.close()
                    srv.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()

            with mock.patch.object(reaper, "get_proc_info", return_value=(euid, 1, start_key, 20000, 0)):
                ok, delivered, reason = reaper.send_verified_broker_shutdown(sock_path, my_pid, start_key, euid, timeout=2.0)
            t.join(timeout=3.0)
            self.assertFalse(ok)
            self.assertTrue(delivered)
            self.assertEqual(reason, "unexpected_json_rpc_reply")

    def test_rejects_boolean_true_id_in_rpc_reply(self):
        euid = os.geteuid()
        my_pid = os.getpid()
        start_key = (12345, 0)

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "broker.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(1)

            def serve_once():
                conn, _ = srv.accept()
                try:
                    conn.recv(4096)
                    conn.sendall(b'{"id":true,"result":{}}\n')
                finally:
                    conn.close()
                    srv.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()

            with mock.patch.object(reaper, "get_proc_info", return_value=(euid, 1, start_key, 20000, 0)):
                ok, delivered, reason = reaper.send_verified_broker_shutdown(sock_path, my_pid, start_key, euid, timeout=2.0)
            t.join(timeout=3.0)
            self.assertFalse(ok)
            self.assertTrue(delivered)
            self.assertEqual(reason, "unexpected_json_rpc_reply")


class TestLinuxPidfdEscalationAndCliGuards(unittest.TestCase):
    def test_classify_member_state_distinguishes_unknown_from_gone(self):
        with mock.patch.object(reaper, "get_proc_info", return_value=None), mock.patch.object(
            reaper, "is_pid_live", return_value=True
        ), mock.patch.object(reaper, "is_zombie", return_value=False):
            st = reaper.classify_member_state(100, (1, 0), 1000)
            self.assertEqual(st, "unknown")
            self.assertFalse(reaper.is_original_process_dead(st))

        with mock.patch.object(reaper, "get_proc_info", return_value=None), mock.patch.object(
            reaper, "is_pid_live", return_value=False
        ):
            st = reaper.classify_member_state(100, (1, 0), 1000)
            self.assertEqual(st, "gone")
            self.assertTrue(reaper.is_original_process_dead(st))

        # Ownership change ('foreign') is not proof of death.
        self.assertFalse(reaper.is_original_process_dead("foreign"))
        self.assertTrue(reaper.is_original_process_dead("reused"))

    def test_linux_deleted_node_exe_suffix_is_recognized(self):
        with mock.patch.object(reaper.platform, "system", return_value="Linux"):
            self.assertEqual(reaper._exe_basename("/usr/bin/node (deleted)"), "node")
            self.assertTrue(reaper._is_node_executable(reaper._exe_basename("/usr/bin/node-22 (deleted)")))

    def test_pin_tree_closes_opened_fds_on_partial_failure(self):
        closed = []
        fake_open = mock.MagicMock(side_effect=[11, OSError("ESRCH")])
        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper, "_linux_proc_matches_caller_pid_ns", return_value=(True, "ok")
        ), mock.patch.object(reaper, "_verify_pidfd_matches_pid", return_value=True), mock.patch.object(
            reaper.os, "pidfd_open", fake_open, create=True
        ), mock.patch.object(reaper, "classify_member_state", return_value="alive_same"), mock.patch.object(
            reaper.os, "close", side_effect=lambda fd: closed.append(fd)
        ):
            pidfds, reason = reaper.pin_tree_pidfds({100: 1, 101: 2}, 1000)
            self.assertIsNone(pidfds)
            self.assertTrue(reason.startswith("pidfd_open_failed:"))
            self.assertEqual(closed, [11])

        # Confirmed zombie descendant must be excluded cleanly from pidfd pinning.
        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper, "_linux_proc_matches_caller_pid_ns", return_value=(True, "ok")
        ), mock.patch.object(reaper, "_verify_pidfd_matches_pid", return_value=True), mock.patch.object(
            reaper.os, "pidfd_open", return_value=22, create=True
        ) as open_mock, mock.patch.object(
            reaper, "classify_member_state", side_effect=["alive_same", "alive_same", "gone"]
        ), mock.patch.object(
            reaper, "is_zombie", return_value=True
        ):
            z_pidfds, z_reason = reaper.pin_tree_pidfds({100: 1, 101: 2}, 1000)
            self.assertEqual(z_reason, "ok")
            self.assertEqual(z_pidfds, {100: 22})
            open_mock.assert_called_once_with(100, 0)

        # Mismatched /proc PID namespace must refuse before opening any pidfds.
        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper.os, "pidfd_open", create=True
        ) as ns_open, mock.patch.object(
            reaper.os, "readlink", return_value="999999"
        ), mock.patch.object(reaper.os, "getpid", return_value=42):
            ns_pidfds, ns_reason = reaper.pin_tree_pidfds({100: 1}, 1000)
            self.assertIsNone(ns_pidfds)
            self.assertIn("proc_pid_ns_mismatch", ns_reason)
            ns_open.assert_not_called()

        # Mismatched fdinfo Pid: must close the opened pidfd and fail closed.
        closed2 = []
        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper, "_linux_proc_matches_caller_pid_ns", return_value=(True, "ok")
        ), mock.patch.object(reaper, "_verify_pidfd_matches_pid", return_value=False), mock.patch.object(
            reaper.os, "pidfd_open", return_value=33, create=True
        ), mock.patch.object(reaper, "classify_member_state", return_value="alive_same"), mock.patch.object(
            reaper.os, "close", side_effect=lambda fd: closed2.append(fd)
        ):
            bad_pidfds, bad_reason = reaper.pin_tree_pidfds({100: 1}, 1000)
            self.assertIsNone(bad_pidfds)
            self.assertEqual(bad_reason, "pidfd_ns_verify_failed:100")
            self.assertEqual(closed2, [33])

    def test_sample_surviving_members_aborts_on_busy_cpu_and_foreign_member(self):
        # 100ms CPU delta exceeds 50ms threshold => abort escalation.
        proc_seq = [(1000, 1, 1, 20000, 10_000_000), (1000, 1, 1, 20001, 120_000_000)]
        with mock.patch.object(reaper, "classify_member_state", return_value="alive_same"), mock.patch.object(
            reaper, "get_proc_info", side_effect=proc_seq
        ), mock.patch.object(reaper.time, "sleep"):
            ok, alive, reason = reaper.sample_surviving_members_idle({100: 1}, 1000)
            self.assertFalse(ok)
            self.assertEqual(alive, [])
            self.assertEqual(reason, "members_busy_cpu")

        # Surviving member whose UID changed ('foreign') must veto before signaling anyone.
        with mock.patch.object(reaper, "classify_member_state", side_effect=["gone", "foreign"]):
            ok, alive, reason = reaper.sample_surviving_members_idle({100: 1, 101: 2}, 1000)
            self.assertFalse(ok)
            self.assertEqual(reason, "unexpected_member_state:101:foreign")

    @unittest.skipIf(not hasattr(signal, "SIGKILL"), "POSIX SIGKILL required")
    def test_escalation_aborts_if_claude_session_appears_before_sigkill(self):
        sent = []
        precond_results = [(True, "ok"), (False, "live_claude_pid:555")]
        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper.signal, "pidfd_send_signal", side_effect=lambda fd, sig: sent.append((fd, sig)), create=True
        ), mock.patch.object(
            reaper, "verify_escalation_preconditions", side_effect=precond_results
        ), mock.patch.object(
            reaper, "classify_member_state", return_value="alive_same"
        ), mock.patch.object(
            reaper, "wait_for_tree_exit", return_value=[100]
        ):
            ok, reason = reaper.escalate_pinned_tree(
                {100: 21}, 100, 1, {100: 1}, "/tmp/broker.sock", 1000, 0.1
            )
            self.assertFalse(ok)
            self.assertEqual(reason, "abort_before_SIGKILL:live_claude_pid:555")
            self.assertEqual(sent, [(21, signal.SIGTERM)])

    def test_escalation_requires_verified_idle_socket_while_broker_alive(self):
        with mock.patch.object(
            reaper, "sample_surviving_members_idle", return_value=(True, [100], "ok")
        ), mock.patch.object(
            reaper, "list_all_process_edges", return_value=([(100, 1, 1000)], False)
        ), mock.patch.object(
            reaper, "has_live_claude_session", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "has_protected_codex_descendant", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "classify_member_state", return_value="alive_same"
        ), mock.patch.object(
            reaper, "check_socket_idle", return_value="unknown"
        ):
            ok, reason = reaper.verify_escalation_preconditions(100, 1, {100: 1}, "/nonexistent/broker.sock", 1000)
            self.assertFalse(ok)
            self.assertEqual(reason, "socket_state:unknown")
            # Post-ACK closed listener (socket unlinked) succeeds if closed-listener FD check verifies idle.
            with mock.patch.object(
                reaper, "_verify_non_replaceable_dir_chain", return_value=(True, "ok")
            ), mock.patch.object(
                reaper.os, "lstat", side_effect=FileNotFoundError
            ), mock.patch.object(
                reaper, "_verify_linux_closed_listener_idle", return_value="idle"
            ):
                ok_cl, reason_cl = reaper.verify_escalation_preconditions(
                    100, 1, {100: 1}, "/tmp/cxc/broker.sock", 1000, orig_sock_id=(1, 2)
                )
                self.assertTrue(ok_cl, reason_cl)
            with mock.patch.object(
                reaper, "_live_path_safe_to_clear_intent", return_value=(False, "replacement_still_names_dead_pid:100")
            ):
                ok2, reason2 = reaper.verify_escalation_preconditions(
                    100, 1, {100: 1}, "/tmp/broker.sock", 1000, pinned_records=[("/tmp/ws/broker.json", 9, 1, 2)]
                )
                self.assertFalse(ok2)
                self.assertIn("replacement_still_names_dead_pid:100", reason2)
            # An untracked sibling surviving in the broker's PGID must abort escalation before signaling.
            with mock.patch.object(
                reaper, "list_pgid_survivors", return_value=(True, [777], "ok")
            ):
                ok3, reason3 = reaper.verify_escalation_preconditions(
                    100, 1, {100: 1}, "/tmp/broker.sock", 1000
                )
                self.assertFalse(ok3)
                self.assertEqual(reason3, "new_pgid_member:777")

    def _fake_sock_lstat(self, uid=1000):
        return os.stat_result((stat.S_IFSOCK | 0o600, 55, 77, 1, uid, 0, 0, 0, 0, 0))

    def test_apply_retires_broker_json_even_when_worker_survives_and_propagates_failure(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        fake_sock = mock.MagicMock()
        with contextlib.ExitStack() as stack:
            for attr, kwargs in (
                ("_has_host_wide_pid_visibility", {"return_value": (True, "ok")}),
                ("_get_process_pgid", {"return_value": 100}),
                ("discover_and_pin_broker_json", {"return_value": (True, list(pinned), "ok")}),
                ("_verify_non_replaceable_dir_chain", {"return_value": (True, "ok")}),
                ("_original_socket_still_present", {"return_value": (True, "socket_gone")}),
                ("_live_path_safe_to_clear_intent", {"return_value": (True, "ok")}),
                ("record_pending_retirements", {"return_value": (True, {(100, 1, "unix:/tmp/b.sock", "/tmp/ws/broker.json", 1, 2, "{}")}, "ok")}),
                ("_verify_live_paths_neutralized", {"return_value": (True, "ok")}),
                ("sample_tree_idle", {"return_value": ("idle", {100: 1, 101: 2}, [(100, 1, 1000), (101, 100, 1000)])}),
                ("capture_tree_snapshot", {"return_value": ("ok", {100: (1, 0), 101: (2, 0)}, [(100, 1, 1000), (101, 100, 1000)])}),
                ("has_live_claude_session", {"return_value": (False, "none")}),
                ("has_protected_codex_descendant", {"return_value": (False, "none")}),
                ("check_socket_idle", {"return_value": "idle"}),
                ("connect_and_verify_broker_socket", {"return_value": (fake_sock, "ok")}),
                ("send_shutdown_on_verified_socket", {"return_value": (True, True, "acked")}),
                ("wait_for_tree_exit", {"return_value": [101]}),
                ("classify_member_state", {"return_value": "gone"}),
                ("list_pgid_survivors", {"return_value": (True, [], "ok")}),
            ):
                stack.enter_context(mock.patch.object(reaper, attr, **kwargs))
            stack.enter_context(mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)))
            close_bj = stack.enter_context(mock.patch.object(reaper, "close_pinned_broker_json"))
            remove_mock = stack.enter_context(mock.patch.object(reaper, "remove_pending_retirements", return_value=(True, "ok")))
            retire_mock = stack.enter_context(mock.patch.object(reaper, "retire_pinned_broker_json_fd", return_value="retired"))
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1, 101: 2}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertIn("still_alive_after_rpc", detail)
            self.assertIn("ws:retired", detail)
            self.assertEqual(retire_mock.call_count, 2)
            remove_mock.assert_not_called()
            close_bj.assert_called_once()

    def test_apply_retires_after_unacked_delivery_if_broker_dies(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        fake_sock = mock.MagicMock()
        with contextlib.ExitStack() as stack:
            for attr, kwargs in (
                ("_has_host_wide_pid_visibility", {"return_value": (True, "ok")}),
                ("_get_process_pgid", {"return_value": 100}),
                ("discover_and_pin_broker_json", {"return_value": (True, list(pinned), "ok")}),
                ("_verify_non_replaceable_dir_chain", {"return_value": (True, "ok")}),
                ("_original_socket_still_present", {"return_value": (True, "socket_gone")}),
                ("_live_path_safe_to_clear_intent", {"return_value": (True, "ok")}),
                ("close_pinned_broker_json", {}),
                ("record_pending_retirements", {"return_value": (True, {(100, 1, "unix:/tmp/b.sock", "/tmp/ws/broker.json", 1, 2, "{}")}, "ok")}),
                ("remove_pending_retirements", {"return_value": (True, "ok")}),
                ("_verify_live_paths_neutralized", {"return_value": (True, "ok")}),
                ("sample_tree_idle", {"return_value": ("idle", {100: 1}, [(100, 1, 1000)])}),
                ("capture_tree_snapshot", {"return_value": ("ok", {100: (1, 0)}, [(100, 1, 1000)])}),
                ("has_live_claude_session", {"return_value": (False, "none")}),
                ("has_protected_codex_descendant", {"return_value": (False, "none")}),
                ("check_socket_idle", {"return_value": "idle"}),
                ("connect_and_verify_broker_socket", {"return_value": (fake_sock, "ok")}),
                ("send_shutdown_on_verified_socket", {"return_value": (False, True, "rpc_timeout")}),
                ("wait_for_tree_exit", {"return_value": []}),
                ("classify_member_state", {"return_value": "gone"}),
                ("list_pgid_survivors", {"return_value": (True, [], "ok")}),
            ):
                stack.enter_context(mock.patch.object(reaper, attr, **kwargs))
            stack.enter_context(mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)))
            retire_mock = stack.enter_context(mock.patch.object(reaper, "retire_pinned_broker_json_fd", return_value="retired"))
            esc_mock = stack.enter_context(mock.patch.object(reaper, "escalate_pinned_tree"))
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertIn("rpc_unacked_broker_dead", detail)
            self.assertIn("ws:retired", detail)
            self.assertEqual(retire_mock.call_count, 2)
            esc_mock.assert_not_called()

    def test_apply_propagates_retire_write_failure(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        fake_sock = mock.MagicMock()
        with contextlib.ExitStack() as stack:
            for attr, kwargs in (
                ("_has_host_wide_pid_visibility", {"return_value": (True, "ok")}),
                ("_get_process_pgid", {"return_value": 100}),
                ("discover_and_pin_broker_json", {"return_value": (True, list(pinned), "ok")}),
                ("_verify_non_replaceable_dir_chain", {"return_value": (True, "ok")}),
                ("_original_socket_still_present", {"return_value": (True, "socket_gone")}),
                ("close_pinned_broker_json", {}),
                ("record_pending_retirements", {"return_value": (True, {(100, 1, "unix:/tmp/b.sock", "/tmp/ws/broker.json", 1, 2, "{}")}, "ok")}),
                ("_verify_live_paths_neutralized", {"return_value": (True, "ok")}),
                ("sample_tree_idle", {"return_value": ("idle", {100: 1}, [(100, 1, 1000)])}),
                ("capture_tree_snapshot", {"return_value": ("ok", {100: (1, 0)}, [(100, 1, 1000)])}),
                ("has_live_claude_session", {"return_value": (False, "none")}),
                ("has_protected_codex_descendant", {"return_value": (False, "none")}),
                ("check_socket_idle", {"return_value": "idle"}),
                ("connect_and_verify_broker_socket", {"return_value": (fake_sock, "ok")}),
                ("send_shutdown_on_verified_socket", {"return_value": (True, True, "acked")}),
                ("wait_for_tree_exit", {"return_value": []}),
                ("classify_member_state", {"return_value": "gone"}),
                ("list_pgid_survivors", {"return_value": (True, [], "ok")}),
                ("retire_pinned_broker_json_fd", {"side_effect": ["retired", "retire_write_failed"]}),
            ):
                stack.enter_context(mock.patch.object(reaper, attr, **kwargs))
            stack.enter_context(mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)))
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertIn("broker_json_retire_failed", detail)
            self.assertIn("/tmp/ws/broker.json", detail)

    def test_apply_aborts_if_live_path_replaced_after_phase1(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        fake_sock = mock.MagicMock()
        with mock.patch.object(reaper, "_has_host_wide_pid_visibility", return_value=(True, "ok")), mock.patch.object(
            reaper, "_get_process_pgid", return_value=100
        ), mock.patch.object(
            reaper, "list_pgid_survivors", return_value=(True, [], "ok")
        ), mock.patch.object(
            reaper, "discover_and_pin_broker_json", return_value=(True, list(pinned), "ok")
        ), mock.patch.object(
            reaper, "_verify_non_replaceable_dir_chain", return_value=(True, "ok")
        ), mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)), mock.patch.object(
            reaper, "close_pinned_broker_json"
        ), mock.patch.object(
            reaper, "record_pending_retirements", return_value=(True, {(100, 1, "unix:/tmp/b.sock", "/tmp/ws/broker.json", 1, 2, "{}")}, "ok")
        ), mock.patch.object(
            reaper, "sample_tree_idle", return_value=("idle", {100: 1}, [(100, 1, 1000)])
        ), mock.patch.object(
            reaper, "capture_tree_snapshot", return_value=("ok", {100: (1, 0)}, [(100, 1, 1000)])
        ), mock.patch.object(
            reaper, "has_live_claude_session", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "has_protected_codex_descendant", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "check_socket_idle", return_value="idle"
        ), mock.patch.object(
            reaper, "connect_and_verify_broker_socket", return_value=(fake_sock, "ok")
        ), mock.patch.object(
            reaper, "retire_pinned_broker_json_fd", return_value="retired"
        ), mock.patch.object(
            reaper, "_verify_live_paths_neutralized", return_value=(False, "live_broker_json_inode_replaced:/tmp/ws/broker.json")
        ), mock.patch.object(
            reaper, "send_shutdown_on_verified_socket"
        ) as rpc_mock:
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertIn("skip_pre_rpc_path_check", detail)
            rpc_mock.assert_not_called()

    def test_apply_aborts_before_rpc_if_phase1_pid_neutralize_fails(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        fake_sock = mock.MagicMock()
        with mock.patch.object(reaper, "_has_host_wide_pid_visibility", return_value=(True, "ok")), mock.patch.object(
            reaper, "_get_process_pgid", return_value=100
        ), mock.patch.object(
            reaper, "list_pgid_survivors", return_value=(True, [], "ok")
        ), mock.patch.object(
            reaper, "discover_and_pin_broker_json", return_value=(True, list(pinned), "ok")
        ), mock.patch.object(
            reaper, "_verify_non_replaceable_dir_chain", return_value=(True, "ok")
        ), mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)), mock.patch.object(
            reaper, "close_pinned_broker_json"
        ), mock.patch.object(
            reaper, "record_pending_retirements", return_value=(True, {(100, 1, "unix:/tmp/b.sock", "/tmp/ws/broker.json", 1, 2, "{}")}, "ok")
        ), mock.patch.object(
            reaper, "remove_pending_retirements", return_value=(True, "ok")
        ), mock.patch.object(
            reaper, "sample_tree_idle", return_value=("idle", {100: 1}, [(100, 1, 1000)])
        ), mock.patch.object(
            reaper, "has_live_claude_session", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "has_protected_codex_descendant", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "check_socket_idle", return_value="idle"
        ), mock.patch.object(
            reaper, "connect_and_verify_broker_socket", return_value=(fake_sock, "ok")
        ), mock.patch.object(
            reaper, "retire_pinned_broker_json_fd", return_value="retire_write_failed"
        ), mock.patch.object(
            reaper, "send_shutdown_on_verified_socket"
        ) as rpc_mock:
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertIn("skip_pre_shutdown_pid_neutralize_failed", detail)
            rpc_mock.assert_not_called()

    def test_apply_never_escalates_or_mutates_broker_json_on_connect_peer_mismatch(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        with mock.patch.object(reaper, "_has_host_wide_pid_visibility", return_value=(True, "ok")), mock.patch.object(
            reaper, "_get_process_pgid", return_value=100
        ), mock.patch.object(
            reaper, "list_pgid_survivors", return_value=(True, [], "ok")
        ), mock.patch.object(
            reaper, "discover_and_pin_broker_json", return_value=(True, list(pinned), "ok")
        ), mock.patch.object(
            reaper, "_verify_non_replaceable_dir_chain", return_value=(True, "ok")
        ), mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)), mock.patch.object(
            reaper, "pin_tree_pidfds", return_value=({100: 31}, "ok")
        ), mock.patch.object(reaper, "close_pidfds") as close_mock, mock.patch.object(
            reaper, "close_pinned_broker_json"
        ), mock.patch.object(
            reaper, "record_pending_retirements", return_value=(True, set(), "ok")
        ), mock.patch.object(
            reaper, "remove_pending_retirements", return_value=(True, "none")
        ), mock.patch.object(
            reaper, "sample_tree_idle", return_value=("idle", {100: 1}, [(100, 1, 1000)])
        ), mock.patch.object(
            reaper, "has_live_claude_session", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "has_protected_codex_descendant", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "check_socket_idle", return_value="idle"
        ), mock.patch.object(
            reaper, "connect_and_verify_broker_socket", return_value=(None, "peer_mismatch:pid=9")
        ), mock.patch.object(
            reaper, "retire_pinned_broker_json_fd"
        ) as retire_mock, mock.patch.object(
            reaper, "escalate_pinned_tree"
        ) as esc_mock:
            ok, reason = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, True, 0.1
            )
            self.assertFalse(ok)
            self.assertEqual(reason, "rpc_failed:peer_mismatch:pid=9")
            retire_mock.assert_not_called()
            esc_mock.assert_not_called()
            close_mock.assert_called_once()

    def test_apply_aborts_if_external_client_connects_after_phase1(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        fake_sock = mock.MagicMock()
        with mock.patch.object(reaper, "_has_host_wide_pid_visibility", return_value=(True, "ok")), mock.patch.object(
            reaper, "_get_process_pgid", return_value=100
        ), mock.patch.object(
            reaper, "list_pgid_survivors", return_value=(True, [], "ok")
        ), mock.patch.object(
            reaper, "discover_and_pin_broker_json", return_value=(True, list(pinned), "ok")
        ), mock.patch.object(
            reaper, "_verify_non_replaceable_dir_chain", return_value=(True, "ok")
        ), mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)), mock.patch.object(
            reaper, "close_pinned_broker_json"
        ), mock.patch.object(
            reaper, "record_pending_retirements", return_value=(True, {(100, 1, "unix:/tmp/b.sock", "/tmp/ws/broker.json", 1, 2, "{}")}, "ok")
        ), mock.patch.object(
            reaper, "sample_tree_idle", return_value=("idle", {100: 1}, [(100, 1, 1000)])
        ), mock.patch.object(
            reaper, "capture_tree_snapshot", return_value=("ok", {100: (1, 0)}, [(100, 1, 1000)])
        ), mock.patch.object(
            reaper, "has_live_claude_session", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "has_protected_codex_descendant", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "check_socket_idle", side_effect=["idle", "idle", "busy"]
        ), mock.patch.object(
            reaper, "connect_and_verify_broker_socket", return_value=(fake_sock, "ok")
        ), mock.patch.object(
            reaper, "retire_pinned_broker_json_fd", return_value="retired"
        ), mock.patch.object(
            reaper, "_verify_live_paths_neutralized", return_value=(True, "ok")
        ), mock.patch.object(
            reaper, "send_shutdown_on_verified_socket"
        ) as rpc_mock:
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertEqual(detail, "skip_post_phase1_socket_busy")
            rpc_mock.assert_not_called()

    def test_apply_aborts_if_worker_becomes_busy_after_phase1(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        fake_sock = mock.MagicMock()
        with mock.patch.object(reaper, "_has_host_wide_pid_visibility", return_value=(True, "ok")), mock.patch.object(
            reaper, "_get_process_pgid", return_value=100
        ), mock.patch.object(
            reaper, "list_pgid_survivors", return_value=(True, [], "ok")
        ), mock.patch.object(
            reaper, "discover_and_pin_broker_json", return_value=(True, list(pinned), "ok")
        ), mock.patch.object(
            reaper, "_verify_non_replaceable_dir_chain", return_value=(True, "ok")
        ), mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)), mock.patch.object(
            reaper, "close_pinned_broker_json"
        ), mock.patch.object(
            reaper, "record_pending_retirements", return_value=(True, {(100, 1, "unix:/tmp/b.sock", "/tmp/ws/broker.json", 1, 2, "{}")}, "ok")
        ), mock.patch.object(
            reaper,
            "sample_tree_idle",
            side_effect=[("idle", {100: 1}, [(100, 1, 1000)]), ("busy", {100: 1}, [(100, 1, 1000)])],
        ), mock.patch.object(
            reaper, "has_live_claude_session", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "has_protected_codex_descendant", return_value=(False, "none")
        ), mock.patch.object(
            reaper, "check_socket_idle", return_value="idle"
        ), mock.patch.object(
            reaper, "connect_and_verify_broker_socket", return_value=(fake_sock, "ok")
        ), mock.patch.object(
            reaper, "retire_pinned_broker_json_fd", return_value="retired"
        ), mock.patch.object(
            reaper, "send_shutdown_on_verified_socket"
        ) as rpc_mock:
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertEqual(detail, "skip_post_phase1_tree:busy")
            rpc_mock.assert_not_called()

    def test_cli_flag_validation_and_incomplete_proc_surface(self):
        # Abbreviated opt-in flags (--a --b) must be rejected (allow_abbrev=False).
        with mock.patch.object(sys, "argv", ["reap-codex-brokers.py", "--a", "--b"]):
            with self.assertRaises(SystemExit) as cm:
                reaper.main()
            self.assertEqual(cm.exception.code, 2)
        with mock.patch.object(sys, "argv", ["reap-codex-brokers.py", "--apply"]):
            self.assertEqual(reaper.main(), 2)
        with mock.patch.object(
            sys, "argv", ["reap-codex-brokers.py", "--apply", "--best-effort-shutdown"]
        ), mock.patch.object(reaper, "fcntl", None):
            self.assertEqual(reaper.main(), 2)
        with mock.patch.object(
            sys, "argv", ["reap-codex-brokers.py", "--apply", "--best-effort-shutdown", "--dry-run"]
        ):
            self.assertEqual(reaper.main(), 2)
        with mock.patch.object(reaper.platform, "system", return_value="Darwin"), mock.patch.object(
            sys, "argv", ["reap-codex-brokers.py", "--apply", "--best-effort-shutdown", "--force-kill"]
        ):
            self.assertEqual(reaper.main(), 2)
        with mock.patch.object(sys, "argv", ["reap-codex-brokers.py", "--dry-run"]), mock.patch.object(
            reaper, "check_dependencies"
        ), mock.patch.object(reaper.os, "geteuid", return_value=1000, create=True), mock.patch.object(
            reaper, "list_all_process_edges", return_value=([], True)
        ):
            self.assertEqual(reaper.main(), 1)

    def test_shutdown_rpc_requires_empty_object_result(self):
        for bad_reply in (
            b'{"id":1,"result":false}\n',
            b'{"id":1,"result":null}\n',
            b'{"id":1,"result":{"ok":false}}\n',
            b'{"id":1,"result":[]}\n',
        ):
            sock = mock.MagicMock()
            sock.recv.side_effect = [bad_reply, b""]
            acked, delivered, reason = reaper.send_shutdown_on_verified_socket(sock, timeout=1.0)
            self.assertFalse(acked)
            self.assertTrue(delivered)
            self.assertEqual(reason, "unexpected_json_rpc_reply")

        ok_sock = mock.MagicMock()
        ok_sock.recv.side_effect = [b'{"id":1,"result":{}}\n', b""]
        acked, delivered, reason = reaper.send_shutdown_on_verified_socket(ok_sock, timeout=1.0)
        self.assertTrue(acked)
        self.assertTrue(delivered)
        self.assertEqual(reason, "acked")

        # Fragmented reply exceeding MAX_RPC_REPLY_BYTES must be capped and rejected.
        big_sock = mock.MagicMock()
        big_sock.recv.side_effect = lambda n: b"x" * n
        acked_b, delivered_b, reason_b = reaper.send_shutdown_on_verified_socket(big_sock, timeout=1.0)
        self.assertFalse(acked_b)
        self.assertTrue(delivered_b)
        self.assertEqual(reason_b, "rpc_reply_too_large")

    def test_linux_is_zombie_requires_single_thread(self):
        # Thread-group leader in state Z with Threads: 2 (sibling thread alive) must NOT be treated as zombie.
        def fake_open_multi(path, *args, **kwargs):
            if path.endswith("/stat"):
                return io.StringIO("123 (node) Z 1 123 123 0 -1 0 0 0 0 0 0 0 0 0 20 0 2 0 100\n")
            if path.endswith("/status"):
                return io.StringIO("Name:\tnode\nState:\tZ (zombie)\nThreads:\t2\n")
            raise FileNotFoundError(path)

        def fake_open_single(path, *args, **kwargs):
            if path.endswith("/stat"):
                return io.StringIO("123 (node) Z 1 123 123 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100\n")
            if path.endswith("/status"):
                return io.StringIO("Name:\tnode\nState:\tZ (zombie)\nThreads:\t1\n")
            raise FileNotFoundError(path)

        with mock.patch.object(reaper.platform, "system", return_value="Linux"):
            with mock.patch("builtins.open", side_effect=fake_open_multi):
                self.assertFalse(reaper.is_zombie(123))
            with mock.patch("builtins.open", side_effect=fake_open_single):
                self.assertTrue(reaper.is_zombie(123))

    def test_apply_refuses_broker_not_leading_its_process_group(self):
        with mock.patch.object(reaper, "_has_host_wide_pid_visibility", return_value=(True, "ok")), mock.patch.object(
            reaper, "_get_process_pgid", return_value=50
        ), mock.patch.object(
            reaper, "discover_and_pin_broker_json"
        ) as disc_mock:
            ok, reason = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertEqual(reason, "skip_broker_not_pgid_leader:50")
            disc_mock.assert_not_called()

    def test_live_claude_veto_blocks_uninspectable_exe_path(self):
        # Readable argv (e.g. symlink alias) with unreadable /proc/<pid>/exe must fail closed.
        with mock.patch.object(reaper, "get_process_argv", return_value=["/tmp/my-alias", "--chat"]), mock.patch.object(
            reaper, "get_process_exe_path", return_value=None
        ), mock.patch.object(reaper, "is_pid_live", return_value=True), mock.patch.object(
            reaper, "is_zombie", return_value=False
        ), mock.patch.object(reaper, "is_linux_kthread", return_value=False), mock.patch.object(
            reaper, "_is_linux_non_dumpable_system_proc", return_value=False
        ):
            blocked, reason = reaper.has_live_claude_session(1000, [(777, 1, 1000)])
            self.assertTrue(blocked)
            self.assertEqual(reason, "uninspectable_live_exe:777")

    def test_linux_non_dumpable_systemd_user_exempt_only_authoritative_manager_and_pam(self):
        edges = [(353, 1, 1000), (355, 353, 1000)]
        comms = {353: "systemd", 355: "(sd-pam)"}

        def fake_open(path, mode="r", *args, **kwargs):
            if path == "/proc/353/cmdline":
                return io.BytesIO(b"/usr/lib/systemd/systemd\x00--user\x00--deserialize=12\x00")
            if path == "/proc/355/cmdline":
                # Padded NUL cmdline as written by systemd's (sd-pam) title rewrite.
                return io.BytesIO(b"(sd-pam)\x00\x00\x00\x00")
            if path in ("/proc/353/cgroup", "/proc/355/cgroup"):
                return io.StringIO("0::/user.slice/user-1000.slice/user@1000.service/init.scope\n")
            if path == "/proc/999/cmdline":
                return io.BytesIO(b"/usr/lib/systemd/systemd\x00--user\x00")
            if path == "/proc/999/cgroup":
                # Nested delegated cgroup with matching suffix must NOT pass exact cgroup v2 check.
                return io.StringIO(
                    "0::/user.slice/user-1000.slice/user@1000.service/app.slice/user@1000.service/init.scope\n"
                )
            if path == "/proc/400/cmdline":
                return io.BytesIO(b"/usr/local/bin/my-launcher\x00--chat\x00")
            if path == "/proc/400/cgroup":
                return io.StringIO("0::/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service\n")
            raise FileNotFoundError(path)

        # Authoritative MainPID=353 + exact init.scope + NUL-padded (sd-pam) pass cleanly.
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Linux"))
            stack.enter_context(mock.patch.object(reaper, "_get_linux_systemd_user_main_pid", return_value=353))
            stack.enter_context(mock.patch.object(reaper, "get_process_exe_path", return_value=None))
            stack.enter_context(mock.patch.object(reaper, "is_pid_live", return_value=True))
            stack.enter_context(mock.patch.object(reaper, "is_zombie", return_value=False))
            stack.enter_context(mock.patch.object(reaper, "is_linux_kthread", return_value=False))
            stack.enter_context(mock.patch.object(reaper, "_read_linux_proc_comm", side_effect=lambda p: comms.get(p)))
            stack.enter_context(mock.patch("builtins.open", side_effect=fake_open))
            blocked, reason = reaper.has_live_claude_session(1000, edges)
            self.assertFalse(blocked, reason)
            self.assertEqual(reason, "none")

        # Non-MainPID spoof (even in nested matching suffix cgroup) and unknown process fail closed.
        for bad_pid in (999, 400):
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Linux"))
                stack.enter_context(mock.patch.object(reaper, "_get_linux_systemd_user_main_pid", return_value=353))
                stack.enter_context(mock.patch.object(reaper, "get_process_exe_path", return_value=None))
                stack.enter_context(mock.patch.object(reaper, "is_pid_live", return_value=True))
                stack.enter_context(mock.patch.object(reaper, "is_zombie", return_value=False))
                stack.enter_context(mock.patch.object(reaper, "is_linux_kthread", return_value=False))
                stack.enter_context(mock.patch.object(reaper, "_read_linux_proc_comm", return_value="systemd"))
                stack.enter_context(mock.patch("builtins.open", side_effect=fake_open))
                blocked, reason = reaper.has_live_claude_session(1000, [(bad_pid, 1, 1000)])
                self.assertTrue(blocked)
                self.assertEqual(reason, f"uninspectable_live_exe:{bad_pid}")

        # Unavailable MainPID (None) must also fail closed for PID 353.
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Linux"))
            stack.enter_context(mock.patch.object(reaper, "_get_linux_systemd_user_main_pid", return_value=None))
            stack.enter_context(mock.patch.object(reaper, "get_process_exe_path", return_value=None))
            stack.enter_context(mock.patch.object(reaper, "is_pid_live", return_value=True))
            stack.enter_context(mock.patch.object(reaper, "is_zombie", return_value=False))
            stack.enter_context(mock.patch.object(reaper, "is_linux_kthread", return_value=False))
            stack.enter_context(mock.patch.object(reaper, "_read_linux_proc_comm", side_effect=lambda p: comms.get(p)))
            stack.enter_context(mock.patch("builtins.open", side_effect=fake_open))
            blocked, reason = reaper.has_live_claude_session(1000, [(353, 1, 1000)])
            self.assertTrue(blocked)
            self.assertEqual(reason, "uninspectable_live_exe:353")

    def test_apply_requires_host_wide_pid_visibility_on_linux(self):
        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper, "linux_proc_is_restricted", return_value=False
        ), mock.patch.object(reaper, "_linux_proc_matches_caller_pid_ns", return_value=(True, "ok")), mock.patch.object(
            reaper.os, "readlink", return_value="pid:[4026532213]"
        ):
            ok, reason = reaper._has_host_wide_pid_visibility()
            self.assertFalse(ok)
            self.assertIn("private_pid_namespace", reason)

            ok_apply, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok_apply)
            self.assertIn("skip_pid_visibility:private_pid_namespace", detail)

        # Initial host PID namespace passes.
        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper, "linux_proc_is_restricted", return_value=False
        ), mock.patch.object(reaper, "_linux_proc_matches_caller_pid_ns", return_value=(True, "ok")), mock.patch.object(
            reaper.os, "readlink", return_value=f"pid:[{reaper.LINUX_INIT_PID_NS_INO}]"
        ):
            self.assertEqual(reaper._has_host_wide_pid_visibility(), (True, "ok"))

    @unittest.skipIf(os.name != "posix", "POSIX journal semantics")
    def test_replay_preserves_and_reports_surviving_workers_until_exit(self):
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        euid = os.geteuid()
        endpoint = "unix:/tmp/cxc-worker-replay/broker.sock"
        with tempfile.TemporaryDirectory() as tmp:
            state_root = os.path.join(tmp, "codex-companion")
            ws_dir = os.path.join(state_root, "repo-worker")
            os.makedirs(ws_dir)
            bj = os.path.join(ws_dir, "broker.json")
            with open(bj, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "pid": 4242,
                        "endpoint": endpoint,
                        "logFile": "/tmp/cxc-worker-replay/broker.log",
                    },
                    f,
                )
            state_dir = os.path.join(tmp, "reaper-state")
            fake_ctx = {
                "system": platform.system(),
                "machine_id": "test-machine-id",
                "boot_id": "boot-worker-1",
                "pid_ns": "pid:[4026531836]",
                "mnt_ns": "mnt:[4026531840]",
                "time_ns": "time:[4026531834]",
                "root_dev_ino": [1, 2],
            }
            valid_broker_sk = (1000, 1) if platform.system() == "Darwin" else 123456
            valid_worker_sk = (1000, 2) if platform.system() == "Darwin" else 123457
            with mock.patch.object(reaper, "_secondary_state_roots", return_value=[]), mock.patch.object(
                reaper, "_verify_linux_same_fs_view", return_value=(True, "ok")
            ), mock.patch.object(
                reaper, "get_process_env", return_value={"TMP": tmp}
            ), mock.patch.object(reaper, "_account_state_dir", return_value=state_dir), mock.patch.object(
                reaper, "get_process_namespace_context", return_value=fake_ctx
            ):
                ok, pinned, err = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "app-server-broker.mjs", "serve"], euid
                )
                self.assertTrue(ok, err)
                try:
                    rec_ok, _, rec_err = reaper.record_pending_retirements(
                        pinned,
                        4242,
                        valid_broker_sk,
                        endpoint,
                        euid,
                        tree_start_keys={4242: valid_broker_sk, 4243: valid_worker_sk},
                    )
                    self.assertTrue(rec_ok, rec_err)
                finally:
                    reaper.close_pinned_broker_json(pinned)

                # Broker is dead and socket gone, but worker 4243 survived -> retires broker.json AND reports worker!
                with mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(
                    reaper, "classify_member_state", side_effect=lambda p, sk, u: "gone" if p == 4242 else "alive_same"
                ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                    retired, pending, errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(retired, 1)
                    self.assertEqual(pending, 1)
                    self.assertTrue(any("surviving_workers_on_replay:4243:alive_same" in e for e in errs), errs)

                # Malformed workers field in journal must fail closed with schema error without crashing replay.
                jpath = reaper._pending_retirements_path()
                with open(jpath, "r", encoding="utf-8") as jf:
                    jdata = json.load(jf)
                saved_workers = jdata["pending"][0]["workers"]
                jdata["pending"][0]["workers"] = [None]
                with open(jpath, "w", encoding="utf-8") as jf:
                    json.dump(jdata, jf)
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "classify_member_state", return_value="gone"
                ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                    _, bad_pending, bad_errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(bad_pending, 1)
                    self.assertTrue(any("invalid_pending_entry_schema" in e for e in bad_errs), bad_errs)
                jdata["pending"][0]["workers"] = saved_workers
                with open(jpath, "w", encoding="utf-8") as jf:
                    json.dump(jdata, jf)

                # Malformed context (e.g. missing boot_id) must be reported in both replay and count.
                saved_boot = jdata["pending"][0]["context"]["boot_id"]
                del jdata["pending"][0]["context"]["boot_id"]
                with open(jpath, "w", encoding="utf-8") as jf:
                    json.dump(jdata, jf)
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)):
                    _, ctx_pending, ctx_errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(ctx_pending, 1)
                    self.assertTrue(any("invalid_pending_entry_schema" in e for e in ctx_errs), ctx_errs)
                    c_retry, c_prior, c_errs = reaper.count_pending_retirements_for_context(euid)
                    self.assertEqual(c_retry, 0)
                    self.assertEqual(c_prior, [])
                    self.assertTrue(any("invalid_pending_entry_schema" in e for e in c_errs), c_errs)
                jdata["pending"][0]["context"]["boot_id"] = saved_boot
                with open(jpath, "w", encoding="utf-8") as jf:
                    json.dump(jdata, jf)

                # remove_pending_retirements(check_workers=True) must retain entry while journaled worker lives.
                entry_key = reaper._pending_entry_key(jdata["pending"][0])
                with mock.patch.object(
                    reaper, "classify_member_state", side_effect=lambda p, sk, u: "gone" if p == 4242 else "alive_same"
                ):
                    rm_ok, rm_err = reaper.remove_pending_retirements({entry_key}, euid, check_workers=True)
                    self.assertFalse(rm_ok)
                    self.assertIn("surviving_journaled_workers:4243:alive_same", rm_err)

                # Missing/null workers field must be rejected as malformed schema (not treated as empty).
                del jdata["pending"][0]["workers"]
                with open(jpath, "w", encoding="utf-8") as jf:
                    json.dump(jdata, jf)
                with mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                    reaper, "classify_member_state", return_value="gone"
                ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                    _, miss_pending, miss_errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(miss_pending, 1)
                    self.assertTrue(any("invalid_pending_entry_schema" in e for e in miss_errs), miss_errs)
                jdata["pending"][0]["workers"] = saved_workers
                with open(jpath, "w", encoding="utf-8") as jf:
                    json.dump(jdata, jf)

                # Untracked PGID survivor on replay must retain journal and report error —
                # even if the surviving process reused the dead tracked worker's PID (4243)!
                with mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([(4243, 1, euid)], False)
                ), mock.patch.object(
                    reaper, "classify_member_state", side_effect=lambda p, sk, u: "gone" if p == 4242 else "reused"
                ), mock.patch.object(reaper.os, "getpgid", return_value=4242, create=True), mock.patch.object(
                    reaper, "is_zombie", return_value=False
                ), mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")):
                    _, pg_pending, pg_errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(pg_pending, 1)
                    self.assertTrue(any("untracked_pgid_survivors:[4243]" in e for e in pg_errs), pg_errs)

                # Different Linux time/mount namespace on the SAME host+boot must NOT reconcile,
                # AND must report an unresolved other-namespace error in both replay and final count.
                if platform.system() == "Linux":
                    diff_ns_ctx = dict(fake_ctx, mnt_ns="mnt:[9999999999]", time_ns="time:[9999999999]")
                    with mock.patch.object(
                        reaper, "get_process_namespace_context", return_value=diff_ns_ctx
                    ), mock.patch.object(reaper, "list_all_process_edges", return_value=([], False)), mock.patch.object(
                        reaper, "classify_member_state", return_value="gone"
                    ):
                        t_ret, t_pend, t_errs = reaper.reconcile_pending_retirements(euid)
                        self.assertEqual((t_ret, t_pend), (0, 1))
                        self.assertTrue(any("other_namespace_unresolved_retirement" in e for e in t_errs), t_errs)
                        c_ret, c_prior, c_errs = reaper.count_pending_retirements_for_context(euid)
                        self.assertEqual((c_ret, c_prior), (0, []))
                        self.assertTrue(any("other_namespace_unresolved_retirement" in e for e in c_errs), c_errs)

                # Once broker PID is confirmed reused (and worker 4243 is dead), replay skips the numeric
                # PGID scan and clears the journal cleanly even if an unrelated PGID group exists.
                with mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(
                    reaper, "classify_member_state", side_effect=lambda p, sk, u: "reused" if p == 4242 else "gone"
                ), mock.patch.object(reaper, "list_pgid_survivors") as pgid_mock, mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ):
                    retired2, pending2, errs2 = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(pending2, 0)
                    self.assertEqual(errs2, [])
                    pgid_mock.assert_not_called()

                # If plugin SessionEnd completed cleanup (removed both broker.json and session dir),
                # replay must finish and clear the journal once all tracked processes are dead.
                sess_dir = os.path.join(tmp, "cxc-cleaned-sess")
                os.makedirs(sess_dir, mode=0o700)
                sess_st = os.stat(sess_dir)
                sess_ep = f"unix:{os.path.join(sess_dir, 'broker.sock')}"
                with open(bj, "w", encoding="utf-8") as f:
                    json.dump({"pid": 4242, "endpoint": sess_ep, "sessionDir": sess_dir}, f)
                ok_cln, pinned_cln, err_cln = reaper.discover_and_pin_broker_json(
                    4242, sess_ep, ["node", "app-server-broker.mjs", "serve"], euid
                )
                self.assertTrue(ok_cln, err_cln)
                try:
                    rec_cln, _, rec_cln_err = reaper.record_pending_retirements(
                        pinned_cln,
                        4242,
                        valid_broker_sk,
                        sess_ep,
                        euid,
                        orig_sock_id=(sess_st.st_dev, 88888),
                        orig_sock_dir_id=(sess_st.st_dev, sess_st.st_ino),
                        tree_start_keys={4242: valid_broker_sk},
                    )
                    self.assertTrue(rec_cln, rec_cln_err)
                finally:
                    reaper.close_pinned_broker_json(pinned_cln)
                # If socket directory was replaced/covered while broker.json still exists, replay MUST
                # neutralize stale endpoint + cleanup paths (Phase 2) so a later SessionEnd cannot
                # touch the replacement, while STILL retaining the journal entry for inspection!
                with mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                    reaper, "has_live_claude_session", return_value=(False, "none")
                ), mock.patch.object(
                    reaper,
                    "_original_socket_still_present",
                    return_value=(False, f"socket_dir_replaced_or_covered:{sess_ep[5:]}"),
                ):
                    _, rep_pend, rep_errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(rep_pend, 1)
                    self.assertTrue(any("refs_neutralized=retired" in e for e in rep_errs), rep_errs)
                with open(bj, "r", encoding="utf-8") as f:
                    neut = json.load(f)
                self.assertIsNone(neut["pid"])
                self.assertIsNone(neut["endpoint"])
                self.assertNotIn("sessionDir", neut)

                os.unlink(bj)
                os.rmdir(sess_dir)
                # If socket inspection fails (e.g. untrusted/covered dir error) while broker.json is absent,
                # replay MUST retain the journal entry and report the socket error.
                with mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(reaper, "classify_member_state", return_value="gone"), mock.patch.object(
                    reaper,
                    "_original_socket_still_present",
                    return_value=(False, f"socket_dir_replaced_or_covered:{sess_ep[5:]}"),
                ):
                    _, cov_pend, cov_errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(cov_pend, 1)
                    self.assertTrue(any("socket_dir_replaced_or_covered" in e for e in cov_errs), cov_errs)

                # With confirmed session-dir removal on the original mount, replay clears cleanly.
                with mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(reaper, "classify_member_state", return_value="gone"):
                    _, cln_pend, cln_errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(cln_pend, 0)
                    self.assertEqual(cln_errs, [])

                # Removing workspace directory after interrupted shutdown must ALWAYS retain intent.
                with open(bj, "w", encoding="utf-8") as f:
                    json.dump({"pid": 4242, "endpoint": endpoint, "logFile": "/tmp/cxc-worker-replay/broker.log"}, f)
                ok_rm, pinned_rm, err_rm = reaper.discover_and_pin_broker_json(
                    4242, endpoint, ["node", "app-server-broker.mjs", "serve"], euid
                )
                self.assertTrue(ok_rm, err_rm)
                try:
                    rec_rm, _, rec_rm_err = reaper.record_pending_retirements(
                        pinned_rm, 4242, valid_broker_sk, endpoint, euid, tree_start_keys={4242: valid_broker_sk}
                    )
                    self.assertTrue(rec_rm, rec_rm_err)
                finally:
                    reaper.close_pinned_broker_json(pinned_rm)
                os.unlink(bj)
                os.rmdir(ws_dir)
                # Disappeared workspace directory must ALWAYS retain intent (cannot distinguish deletion
                # from a rename or unmounted same-fs bind mount that could later re-expose stale PID).
                with mock.patch.object(
                    reaper, "list_all_process_edges", return_value=([], False)
                ), mock.patch.object(reaper, "classify_member_state", return_value="gone"):
                    _, rm_pend, rm_errs = reaper.reconcile_pending_retirements(euid)
                    self.assertEqual(rm_pend, 1)
                    self.assertTrue(any("workspace_dir_missing_on_replay" in e for e in rm_errs), rm_errs)

    @unittest.skipIf(os.name != "posix", "POSIX fd semantics")
    def test_ensure_state_dir_durable_closes_next_fd_on_fchmod_failure(self):
        real_close = os.close
        closed_fds = []
        opened_leaf = []

        calls = [0]

        def fake_step(cur_fd, comp, euid, built, allow_root_sticky=False, allow_search_only=False):
            calls[0] += 1
            if calls[0] == 1:
                raise FileNotFoundError()
            fd = os.open("/tmp", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            if comp == "leaf":
                opened_leaf.append(fd)
            return fd

        with mock.patch.object(reaper, "_verify_dir_fd_non_replaceable"), mock.patch.object(
            reaper, "_open_verified_dir_step", side_effect=fake_step
        ), mock.patch.object(reaper.os, "mkdir"), mock.patch.object(
            reaper.os, "fstat", return_value=os.stat_result((stat.S_IFDIR | 0o700, 1, 1, 1, os.geteuid(), 0, 0, 0, 0, 0))
        ), mock.patch.object(reaper.os, "fchmod", side_effect=OSError("EIO")), mock.patch.object(
            reaper.os, "close", side_effect=lambda fd: (closed_fds.append(fd), real_close(fd))
        ):
            with self.assertRaises(OSError):
                reaper._ensure_state_dir_durable("/leaf")
            self.assertEqual(len(opened_leaf), 1)
            self.assertIn(opened_leaf[0], closed_fds)

    def test_parse_macos_procargs2_skips_env_for_argv_only(self):
        argc_bytes = (2).to_bytes(4, byteorder=sys.byteorder, signed=True)
        raw = argc_bytes + b"/usr/bin/node\x00\x00node\x00script.js\x00FOO=bar\x00BAZ=qux\x00"
        argv_only, env_only = reaper._parse_macos_procargs2(raw, include_env=False)
        self.assertEqual(argv_only, ["node", "script.js"])
        self.assertEqual(env_only, {})

        argv_full, env_full = reaper._parse_macos_procargs2(raw, include_env=True)
        self.assertEqual(argv_full, ["node", "script.js"])
        self.assertEqual(env_full, {"FOO": "bar", "BAZ": "qux"})

    def test_verified_torn_transition_accepts_out_of_order_block_flush_and_rejects_third_party(self):
        orig = (b"A" * 4096) + (b"B" * 4096)
        intended = (b"X" * 4096) + (b"Y" * 4096)
        # Later 4KB block flushed before earlier 4KB block (power-loss reordering).
        later_block_first = (b"A" * 4096) + (b"Y" * 4096)
        self.assertTrue(reaper._is_verified_torn_transition(later_block_first, orig, intended))
        # Mid-sector short write inside first block.
        short_prefix = (b"X" * 128) + (b"A" * (4096 - 128)) + (b"B" * 4096)
        self.assertTrue(reaper._is_verified_torn_transition(short_prefix, orig, intended))
        # Unrelated replacement bytes of same length must be rejected.
        third_party = (b"A" * 4096) + (b"Z" * 4096)
        self.assertFalse(reaper._is_verified_torn_transition(third_party, orig, intended))
        # Untouched orig is not a torn transition.
        self.assertFalse(reaper._is_verified_torn_transition(orig, orig, intended))

    def test_apply_aborts_before_phase1_if_untracked_pgid_member_present(self):
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        with contextlib.ExitStack() as stack:
            for attr, kwargs in (
                ("_has_host_wide_pid_visibility", {"return_value": (True, "ok")}),
                ("_get_process_pgid", {"return_value": 100}),
                ("discover_and_pin_broker_json", {"return_value": (True, list(pinned), "ok")}),
                ("close_pinned_broker_json", {}),
                ("record_pending_retirements", {"return_value": (True, set(), "ok")}),
                ("remove_pending_retirements", {"return_value": (True, "none")}),
                ("sample_tree_idle", {"return_value": ("idle", {100: 1}, [(100, 1, 1000)])}),
                ("has_live_claude_session", {"return_value": (False, "none")}),
                ("has_protected_codex_descendant", {"return_value": (False, "none")}),
                ("check_socket_idle", {"return_value": "idle"}),
                ("list_pgid_survivors", {"return_value": (True, [777], "ok")}),
            ):
                stack.enter_context(mock.patch.object(reaper, attr, **kwargs))
            stack.enter_context(mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)))
            retire_mock = stack.enter_context(mock.patch.object(reaper, "retire_pinned_broker_json_fd"))
            rpc_mock = stack.enter_context(mock.patch.object(reaper, "send_shutdown_on_verified_socket"))
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertEqual(detail, "skip_pre_phase1_untracked_pgid_members:[777]")
            retire_mock.assert_not_called()
            rpc_mock.assert_not_called()

        # A foreign-UID untracked process in the broker's PGID must still be reported as a survivor.
        with mock.patch.object(
            reaper, "list_all_process_edges", return_value=([(888, 1, 0)], False)
        ), mock.patch.object(reaper.os, "getpgid", return_value=100, create=True), mock.patch.object(
            reaper, "is_zombie", return_value=False
        ):
            ok_f, surv_f, _ = reaper.list_pgid_survivors(100, 1000, {100})
            self.assertTrue(ok_f)
            self.assertEqual(surv_f, [888])

    def test_original_socket_still_present_blocks_matching_inode_even_after_uid_change(self):
        if os.name == "posix":
            euid = os.geteuid()
            other_uid = 0 if euid != 0 else 1
            with tempfile.TemporaryDirectory() as tmp:
                sdir = os.path.join(tmp, "cxc")
                os.makedirs(sdir, mode=0o700)
                sdir_st = os.stat(sdir)
                sdir_dev, sdir_ino = sdir_st.st_dev, sdir_st.st_ino
                sock_path = os.path.join(sdir, "broker.sock")
                st_same_dev_other_uid = os.stat_result(
                    (stat.S_IFSOCK | 0o600, 999, sdir_dev, 1, other_uid, 0, 0, 0, 0, 0)
                )
                real_lstat = os.lstat

                def mock_sock_only_lstat(path, *args, **kwargs):
                    if kwargs.get("dir_fd") is not None and path == "broker.sock":
                        return st_same_dev_other_uid
                    return real_lstat(path, *args, **kwargs)

                with mock.patch.object(reaper.os, "lstat", side_effect=mock_sock_only_lstat):
                    ok, reason = reaper._original_socket_still_present(
                        f"unix:{sock_path}",
                        sdir_dev,
                        999,
                        euid,
                        orig_sock_dir_dev=sdir_dev,
                        orig_sock_dir_ino=sdir_ino,
                    )
                    self.assertFalse(ok)
                    self.assertIn("stale_socket_owner_changed", reason)

                # Same-filesystem bind mount covering session dir (different sdir_ino) must NOT clear endpoint.
                ok_cov_ino, reason_cov_ino = reaper._original_socket_still_present(
                    f"unix:{sock_path}",
                    sdir_dev,
                    999,
                    euid,
                    orig_sock_dir_dev=sdir_dev,
                    orig_sock_dir_ino=sdir_ino + 12345,
                )
                self.assertFalse(ok_cov_ino)
                self.assertIn("socket_dir_replaced_or_covered", reason_cov_ino)

                # Replacement entry under a covered/different mount (st_dev mismatch) must NOT clear endpoint.
                with open(sock_path, "wb"):
                    pass
                ok_cov, reason_cov = reaper._original_socket_still_present(
                    f"unix:{sock_path}", 999999999, 999, euid
                )
                self.assertFalse(ok_cov)
                self.assertIn("socket_mount_unavailable", reason_cov)

                # Confirmed replacement in the verified original parent directory syncs and clears cleanly.
                ok_rep, reason_rep = reaper._original_socket_still_present(
                    f"unix:{sock_path}",
                    sdir_dev,
                    999,
                    euid,
                    orig_sock_dir_dev=sdir_dev,
                    orig_sock_dir_ino=sdir_ino,
                )
                self.assertTrue(ok_rep, reason_rep)
                self.assertEqual(reason_rep, "socket_replaced_or_different")
        else:
            st_changed_uid = os.stat_result((stat.S_IFSOCK | 0o600, 999, 77, 1, 0, 0, 0, 0, 0, 0))
            with mock.patch.object(reaper.os, "lstat", return_value=st_changed_uid):
                ok, reason = reaper._original_socket_still_present("unix:/tmp/cxc/broker.sock", 77, 999, 1000)
                self.assertFalse(ok)
                self.assertIn("stale_socket_owner_changed", reason)

        # Missing socket whose original mount is unavailable (st_dev mismatch on ancestor) must not clear.
        if os.name == "posix":
            ok_dev, reason_dev = reaper._original_socket_still_present(
                "unix:/tmp/nonexistent-cxc-dir/broker.sock", 999999999, 123, os.geteuid()
            )
            self.assertFalse(ok_dev)
            self.assertIn("socket_mount_unavailable", reason_dev)

    def test_refuses_to_reap_tree_containing_reaper_itself(self):
        self_pid = os.getpid()
        with mock.patch.object(reaper, "_has_host_wide_pid_visibility", return_value=(True, "ok")), mock.patch.object(
            reaper, "discover_and_pin_broker_json"
        ) as disc_mock:
            ok, reason = reaper.apply_shutdown_candidate(
                broker_pid=100,
                b_sk=1,
                argv=["node", "app-server-broker.mjs", "serve", "--endpoint", "unix:/tmp/b.sock", "--cwd", "/tmp"],
                endpoint="unix:/tmp/b.sock",
                sock_path="/tmp/b.sock",
                tree_start_keys={100: 1, self_pid: 2},
                euid=1000,
                force_kill=True,
                grace_seconds=5.0,
            )
            self.assertFalse(ok)
            self.assertIn("skip_reaper_in_target_tree", reason)
            disc_mock.assert_not_called()

        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper, "_linux_proc_matches_caller_pid_ns", return_value=(True, "ok")
        ), mock.patch.object(reaper.os, "pidfd_open", create=True) as open_mock:
            pidfds, pin_reason = reaper.pin_tree_pidfds({self_pid: 2}, 1000)
            self.assertIsNone(pidfds)
            self.assertIn("reaper_in_target_tree", pin_reason)
            open_mock.assert_not_called()

    def test_strict_json_rejects_nan_and_infinity_in_broker_records_and_journal(self):
        with self.assertRaises(ValueError):
            reaper._strict_json_loads('{"pid": 100, "extra": NaN}')
        with self.assertRaises(ValueError):
            reaper._strict_json_loads('{"pid": 100, "extra": Infinity}')
        with self.assertRaises(ValueError):
            reaper._strict_json_loads('{"pid": 100, "extra": -Infinity}')
        if os.name == "posix":
            euid = os.geteuid()
            with tempfile.TemporaryDirectory() as tmp:
                bj_nan = os.path.join(tmp, "broker.json")
                nan_raw = b'{"pid": 100, "endpoint": "unix:/tmp/b.sock", "score": NaN}\n'
                with open(bj_nan, "wb") as f:
                    f.write(nan_raw)
                fd = os.open(bj_nan, os.O_RDONLY)
                try:
                    st_code, data, _, _ = reaper._inspect_regular_json_bytes_from_fd(fd, euid)
                    self.assertEqual(st_code, "invalid_json")
                    self.assertIsNone(data)
                finally:
                    os.close(fd)
        # _decode_pending_images must also reject orig_b64 containing NaN.
        nan_bytes = b'{"pid": 100, "endpoint": "unix:/tmp/b.sock", "score": NaN}' + b" " * 40
        p1 = reaper._encode_fitted_broker_json(
            {"pid": None, "endpoint": "unix:/tmp/b.sock", "retiredBy": "codex-broker-reaper"}, len(nan_bytes)
        )
        p2 = reaper._encode_fitted_broker_json(
            {"pid": None, "endpoint": None, "retiredBy": "codex-broker-reaper"}, len(nan_bytes)
        )
        bad_entry = {
            "pid": 100,
            "endpoint": "unix:/tmp/b.sock",
            "retired_payload": {"pid": None, "endpoint": None, "retiredBy": "codex-broker-reaper"},
            "orig_b64": base64.b64encode(nan_bytes).decode("ascii"),
            "phase1_b64": base64.b64encode(p1).decode("ascii"),
            "phase2_b64": base64.b64encode(p2).decode("ascii"),
        }
        self.assertIsNone(reaper._decode_pending_images(bad_entry))

    @unittest.skipIf(os.name != "posix", "POSIX journal/file semantics")
    def test_retry_refuses_when_previously_journaled_record_is_not_pinned(self):
        euid = os.geteuid()
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = os.path.join(tmp, "state")
            ws_a = os.path.join(tmp, "ws-a")
            ws_b = os.path.join(tmp, "ws-b")
            os.makedirs(ws_a, mode=0o700)
            os.makedirs(ws_b, mode=0o700)
            ep = f"unix:{os.path.join(tmp, 'broker.sock')}"
            orig_obj = {"pid": 4242, "endpoint": ep, "pidFile": "/tmp/cxc-1/broker.pid"}
            orig_bytes = (json.dumps(orig_obj, indent=2) + "\n").encode("utf-8")
            p1_obj = reaper._build_retired_broker_json_obj(orig_obj, keep_endpoint=ep)
            p2_obj = reaper._build_retired_broker_json_obj(orig_obj)
            p1_bytes = reaper._encode_fitted_broker_json(p1_obj, len(orig_bytes))
            p2_bytes = reaper._encode_fitted_broker_json(p2_obj, len(orig_bytes))
            bj_a = os.path.join(ws_a, "broker.json")
            bj_b = os.path.join(ws_b, "broker.json")
            for p in (bj_a, bj_b):
                with open(p, "wb") as f:
                    f.write(orig_bytes)
            st_a = os.stat(bj_a)
            st_b = os.stat(bj_b)
            rec_a = (bj_a, -1, st_a.st_dev, st_a.st_ino, p2_obj, orig_bytes, p1_bytes, p2_bytes)
            rec_b = (bj_b, -1, st_b.st_dev, st_b.st_ino, p2_obj, orig_bytes, p1_bytes, p2_bytes)
            ctx = {
                "system": "Linux",
                "machine_id": "m1",
                "boot_id": "b1",
                "pid_ns": "pid:[4026531836]",
                "mnt_ns": "mnt:[1]",
                "time_ns": "time:[1]",
                "root_dev_ino": [1, 2],
            }
            with mock.patch.object(reaper, "_account_state_dir", return_value=state_dir):
                ok1, added1, r1 = reaper.record_pending_retirements(
                    [rec_a, rec_b], 4242, 100, ep, euid, orig_sock_id=(1, 10), orig_sock_dir_id=(1, 9), ctx=ctx
                )
                self.assertTrue(ok1, r1)
                self.assertEqual(len(added1), 2)

                # Retry missing rec_b must refuse before mutating anything.
                ok2, _, r2 = reaper.record_pending_retirements(
                    [rec_a], 4242, 100, ep, euid, orig_sock_id=(1, 10), orig_sock_dir_id=(1, 9), ctx=ctx
                )
                self.assertFalse(ok2)
                self.assertIn("unpinned_pending_records", r2)
                self.assertIn(bj_b, r2)

                # Retry with empty pinned list must also refuse when prior entries exist.
                ok3, _, r3 = reaper.record_pending_retirements(
                    [], 4242, 100, ep, euid, orig_sock_id=(1, 10), orig_sock_dir_id=(1, 9), ctx=ctx
                )
                self.assertFalse(ok3)
                self.assertIn("unpinned_pending_records", r3)

                # Retry with both pinned records succeeds.
                ok4, added4, r4 = reaper.record_pending_retirements(
                    [rec_a, rec_b], 4242, 100, ep, euid, orig_sock_id=(1, 10), orig_sock_dir_id=(1, 9), ctx=ctx
                )
                self.assertTrue(ok4, r4)
                self.assertEqual(added4, set())

    @unittest.skipIf(os.name != "posix", "POSIX file/journal semantics")
    def test_replay_clears_refs_on_removed_session_dir_and_checks_replacement_cleanup_paths(self):
        euid = os.geteuid()
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        self.assertTrue(reaper._should_clear_broker_refs(False, "socket_dir_removed_on_orig_mount:/tmp/s/broker.sock"))
        self.assertTrue(reaper._should_clear_broker_refs(False, "socket_dir_replaced_or_covered:/tmp/s/broker.sock"))
        self.assertFalse(reaper._should_clear_broker_refs(False, "stale_socket_still_present:/tmp/s/broker.sock"))

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = os.path.join(tmp, "state")
            ws_dir = os.path.join(tmp, "ws")
            os.makedirs(ws_dir, mode=0o700)
            bj_path = os.path.join(ws_dir, "broker.json")
            ep = f"unix:{os.path.join(tmp, 'cxc-gone', 'broker.sock')}"
            orig_obj = {
                "pid": 4242,
                "endpoint": ep,
                "pidFile": "/tmp/cxc-gone/broker.pid",
                "logFile": "/tmp/cxc-gone/broker.log",
                "sessionDir": "/tmp/cxc-gone",
            }
            orig_bytes = (json.dumps(orig_obj, indent=2) + "\n").encode("utf-8")
            p1_obj = reaper._build_retired_broker_json_obj(orig_obj, keep_endpoint=ep)
            p2_obj = reaper._build_retired_broker_json_obj(orig_obj)
            p1_bytes = reaper._encode_fitted_broker_json(p1_obj, len(orig_bytes))
            p2_bytes = reaper._encode_fitted_broker_json(p2_obj, len(orig_bytes))
            with open(bj_path, "wb") as f:
                f.write(p1_bytes)
            st = os.stat(bj_path)
            rec = (bj_path, -1, st.st_dev, st.st_ino, p2_obj, orig_bytes, p1_bytes, p2_bytes)
            ctx = {
                "system": "Linux",
                "machine_id": "m1",
                "boot_id": "b1",
                "pid_ns": "pid:[4026531836]",
                "mnt_ns": "mnt:[1]",
                "time_ns": "time:[1]",
                "root_dev_ino": [1, 2],
            }
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(reaper, "_account_state_dir", return_value=state_dir))
                stack.enter_context(mock.patch.object(reaper, "get_process_namespace_context", return_value=ctx))
                stack.enter_context(mock.patch.object(reaper, "classify_member_state", return_value="gone"))
                stack.enter_context(mock.patch.object(reaper, "list_all_process_edges", return_value=({}, False)))
                stack.enter_context(mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "")))
                stack.enter_context(mock.patch.object(reaper, "list_pgid_survivors", return_value=(True, [], "ok")))
                stack.enter_context(
                    mock.patch.object(
                        reaper,
                        "_original_socket_still_present",
                        return_value=(False, f"socket_dir_removed_on_orig_mount:{ep[5:]}"),
                    )
                )
                ok_rec, _, err_rec = reaper.record_pending_retirements(
                    [rec], 4242, 100, ep, euid, orig_sock_id=(1, 10), orig_sock_dir_id=(1, 9), ctx=ctx
                )
                self.assertTrue(ok_rec, err_rec)
                _, remaining, errs = reaper.reconcile_pending_retirements(euid)
                self.assertEqual(remaining, 1)
                self.assertTrue(any("refs_neutralized=retired" in e for e in errs), errs)
                with open(bj_path, "rb") as f:
                    after = json.loads(f.read().decode("utf-8"))
                self.assertEqual(after, {"pid": None, "endpoint": None, "retiredBy": "codex-broker-reaper"})

            # Replacement with pid/endpoint cleared but original cleanup path kept must NOT clear intent.
            rep_path = os.path.join(ws_dir, "broker-rep.json")
            rep_payload = json.dumps(
                {"pid": None, "endpoint": None, "sessionDir": "/tmp/cxc-gone"}
            ).encode("utf-8")
            with open(rep_path, "wb") as f:
                f.write(rep_payload)
            safe, reason = reaper._live_path_safe_to_clear_intent(
                rep_path,
                4242,
                euid,
                retired_endpoint=ep,
                retired_cleanup_paths=reaper._extract_cleanup_paths_from_bytes(orig_bytes),
            )
            self.assertFalse(safe)
            self.assertIn("replacement_still_names_old_sessionDir", reason)
            with open(rep_path, "rb") as f:
                self.assertEqual(f.read(), rep_payload)

    def test_macos_zombie_fallback_and_codesign_unlinked_exe_guard(self):
        # macOS XNU proc_pidinfo(PROC_PIDTBSDINFO) returns None for zombies -> in-process sysctl kinfo_proc detects SZOMB.
        with mock.patch.object(reaper.platform, "system", return_value="Darwin"), mock.patch.object(
            reaper, "get_macos_bsd_status", return_value=None
        ):
            with mock.patch.object(reaper, "_get_macos_kinfo_pstat", return_value=reaper.MACOS_SZOMB):
                self.assertTrue(reaper.is_zombie(2423))
            with mock.patch.object(reaper, "_get_macos_kinfo_pstat", return_value=2):
                self.assertFalse(reaper.is_zombie(4544))

        # get_macos_proc_path must return None when proc_pidpath fails (never mask unlinked vnodes).
        fake_lp = mock.MagicMock()
        fake_lp.proc_pidpath.return_value = 0
        with mock.patch.object(reaper, "_get_macos_libs", return_value=(fake_lp, None, None)):
            self.assertIsNone(reaper.get_macos_proc_path(4544))

        # KERN_PROCARGS2 exec_path extraction helper parses offset-4 launch path cleanly.
        raw_pa2 = (1).to_bytes(4, byteorder=sys.byteorder, signed=True) + b"/Users/u/.local/bin/agy\x00\x00agy\x00"
        self.assertEqual(reaper._parse_macos_procargs2_exec_path(raw_pa2), "/Users/u/.local/bin/agy")
        self.assertIsNone(reaper._parse_macos_procargs2_exec_path(b"\x01\x00\x00\x00\x00"))

        # Positively identified non-runtime unlinked binary (Steam ipcserver) passes has_live_claude_session.
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Darwin"))
            stack.enter_context(mock.patch.object(reaper, "get_process_argv", return_value=["/Applications/Steam/ipcserver"]))
            stack.enter_context(mock.patch.object(reaper, "get_process_exe_path", return_value=None))
            stack.enter_context(mock.patch.object(reaper, "get_process_env", return_value={"HOME": "/Users/u"}))
            stack.enter_context(mock.patch.object(reaper, "is_pid_live", return_value=True))
            stack.enter_context(mock.patch.object(reaper, "is_zombie", return_value=False))
            stack.enter_context(mock.patch.object(reaper, "_read_macos_procargs2_exec_path", return_value="/Applications/Steam/ipcserver"))
            stack.enter_context(
                mock.patch.object(
                    reaper,
                    "_get_macos_codesign_info",
                    return_value=(reaper.MACOS_CS_VALID, "com.valvesoftware.steam", "MXGJJ98X76"),
                )
            )
            self.assertEqual(reaper.has_live_claude_session(501, [(1968, 1, 501)]), (False, "none"))

        # Unknown third-party signed runtime (e.g. Electron app running @anthropic-ai/claude-code) MUST veto!
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Darwin"))
            stack.enter_context(
                mock.patch.object(
                    reaper,
                    "get_process_argv",
                    return_value=["/Applications/MyIDE.app/Contents/MacOS/MyIDE", "/opt/lib/@anthropic-ai/claude-code/cli.js"],
                )
            )
            stack.enter_context(mock.patch.object(reaper, "get_process_exe_path", return_value=None))
            stack.enter_context(mock.patch.object(reaper, "get_process_env", return_value={"ELECTRON_RUN_AS_NODE": "1"}))
            stack.enter_context(mock.patch.object(reaper, "is_pid_live", return_value=True))
            stack.enter_context(mock.patch.object(reaper, "is_zombie", return_value=False))
            stack.enter_context(
                mock.patch.object(
                    reaper, "_read_macos_procargs2_exec_path", return_value="/Applications/MyIDE.app/Contents/MacOS/MyIDE"
                )
            )
            stack.enter_context(
                mock.patch.object(
                    reaper,
                    "_get_macos_codesign_info",
                    return_value=(reaper.MACOS_CS_VALID, "com.example.myide", "ABCD123456"),
                )
            )
            self.assertEqual(reaper.has_live_claude_session(501, [(9001, 1, 501)]), (True, "uninspectable_live_exe:9001"))

        # Unlinked native Claude launched through a renamed symlink (Anthropic team/ident) MUST veto!
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Darwin"))
            stack.enter_context(mock.patch.object(reaper, "get_process_argv", return_value=["/tmp/my-alias", "--chat"]))
            stack.enter_context(mock.patch.object(reaper, "get_process_exe_path", return_value=None))
            stack.enter_context(mock.patch.object(reaper, "get_process_env", return_value={"HOME": "/Users/u"}))
            stack.enter_context(mock.patch.object(reaper, "is_pid_live", return_value=True))
            stack.enter_context(mock.patch.object(reaper, "is_zombie", return_value=False))
            stack.enter_context(mock.patch.object(reaper, "_read_macos_procargs2_exec_path", return_value="/tmp/my-alias"))
            stack.enter_context(
                mock.patch.object(
                    reaper,
                    "_get_macos_codesign_info",
                    return_value=(reaper.MACOS_CS_VALID, "com.anthropic.claude-code", reaper.MACOS_ANTHROPIC_TEAM_ID),
                )
            )
            self.assertEqual(reaper.has_live_claude_session(501, [(81813, 1, 501)]), (True, "uninspectable_live_exe:81813"))

        # Unlinked linker-signed/ad-hoc binary (no Team ID) MUST also fail closed.
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Darwin"))
            stack.enter_context(mock.patch.object(reaper, "get_process_argv", return_value=["/tmp/my-alias"]))
            stack.enter_context(mock.patch.object(reaper, "get_process_exe_path", return_value=None))
            stack.enter_context(mock.patch.object(reaper, "get_process_env", return_value={"HOME": "/Users/u"}))
            stack.enter_context(mock.patch.object(reaper, "is_pid_live", return_value=True))
            stack.enter_context(mock.patch.object(reaper, "is_zombie", return_value=False))
            stack.enter_context(mock.patch.object(reaper, "_read_macos_procargs2_exec_path", return_value="/tmp/my-alias"))
            stack.enter_context(
                mock.patch.object(
                    reaper,
                    "_get_macos_codesign_info",
                    return_value=(reaper.MACOS_CS_VALID | reaper.MACOS_CS_LINKER_SIGNED, "custom-bin", None),
                )
            )
            self.assertEqual(reaper.has_live_claude_session(501, [(7222, 1, 501)]), (True, "uninspectable_live_exe:7222"))

    def test_macos_lsof_correlates_xnu_accepted_reaper_fd_and_pre_phase1_socket_check(self):
        # Real XNU lsof reports the broker's accepted server FD with n<sock_path> and d<server_dev>
        # matching reaper_sock's n->0x<server_dev>, verified by mutual live kernel PCB identity.
        sock_path = "/tmp/cxc-live/broker.sock"
        fake_sock = mock.MagicMock()
        fake_sock.fileno.return_value = 7
        my_pid = os.getpid()
        lsof_xnu = (
            f"p100\n"
            f"f10\nd0x1000\nn{sock_path}\n"
            f"f11\nd0x2000\nn{sock_path}\n"
            f"p{my_pid}\n"
            f"f7\nd0x3000\nn->0x2000\n"
        ).encode("utf-8")

        def fake_inspect_ok(pid, fd):
            if pid == my_pid and fd == 7:
                return ("connected", (0, 0), 0x3000, 0x2000)
            if pid == 100 and fd == 10:
                return ("listener", (0, 0), 0x1000, 0)
            if pid == 100 and fd == 11:
                return ("connected", (0, 0), 0x2000, 0x3000)
            return ("error", None, 0, 0)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Darwin"))
            stack.enter_context(mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(501)))
            stack.enter_context(mock.patch.object(reaper, "find_lsof", return_value="/usr/sbin/lsof"))
            stack.enter_context(mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_xnu))
            stack.enter_context(mock.patch.object(reaper, "_inspect_macos_unix_stream_fd", side_effect=fake_inspect_ok))
            self.assertEqual(
                reaper.check_socket_idle(sock_path, 100, 501, tree_pids={100}, reaper_sock=fake_sock),
                "idle",
            )

        # If the accepted FD was closed/unreadable ('error') OR reused by another client (different PCB),
        # check_socket_idle MUST fail closed with 'unknown' (NEVER 'idle').
        def fake_inspect_closed(pid, fd):
            if pid == my_pid and fd == 7:
                return ("connected", (0, 0), 0x3000, 0x2000)
            if pid == 100 and fd == 10:
                return ("listener", (0, 0), 0x1000, 0)
            return ("error", None, 0, 0)

        def fake_inspect_reused_fd(pid, fd):
            if pid == my_pid and fd == 7:
                return ("connected", (0, 0), 0x3000, 0x2000)
            if pid == 100 and fd == 10:
                return ("listener", (0, 0), 0x1000, 0)
            # Same FD number 11, but now accepted a different client (different PCB & peer PCB)!
            if pid == 100 and fd == 11:
                return ("connected", (0, 0), 0x9999, 0x8888)
            return ("error", None, 0, 0)

        for inspect_fn in (fake_inspect_closed, fake_inspect_reused_fd):
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Darwin"))
                stack.enter_context(mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(501)))
                stack.enter_context(mock.patch.object(reaper, "find_lsof", return_value="/usr/sbin/lsof"))
                stack.enter_context(mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_xnu))
                stack.enter_context(mock.patch.object(reaper, "_inspect_macos_unix_stream_fd", side_effect=inspect_fn))
                self.assertEqual(
                    reaper.check_socket_idle(sock_path, 100, 501, tree_pids={100}, reaper_sock=fake_sock),
                    "unknown",
                )

        # An extra accepted external client FD (n<sock_path>, unmatched device) must return busy.
        lsof_xnu_ext = (
            f"p100\n"
            f"f10\nd0x1000\nn{sock_path}\n"
            f"f11\nd0x2000\nn{sock_path}\n"
            f"f12\nd0x4000\nn{sock_path}\n"
            f"p{my_pid}\n"
            f"f7\nd0x3000\nn->0x2000\n"
        ).encode("utf-8")
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper.platform, "system", return_value="Darwin"))
            stack.enter_context(mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(501)))
            stack.enter_context(mock.patch.object(reaper, "find_lsof", return_value="/usr/sbin/lsof"))
            stack.enter_context(mock.patch.object(reaper.subprocess, "check_output", return_value=lsof_xnu_ext))
            stack.enter_context(mock.patch.object(reaper, "_inspect_macos_unix_stream_fd", side_effect=fake_inspect_ok))
            self.assertEqual(
                reaper.check_socket_idle(sock_path, 100, 501, tree_pids={100}, reaper_sock=fake_sock),
                "busy",
            )

        # Pre-Phase-1 connected-socket failure must refuse BEFORE modifying broker.json.
        pinned = [("/tmp/ws/broker.json", 99, 1, 2)]
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reaper, "_has_host_wide_pid_visibility", return_value=(True, "ok")))
            stack.enter_context(mock.patch.object(reaper, "_get_process_pgid", return_value=100))
            stack.enter_context(mock.patch.object(reaper, "list_pgid_survivors", return_value=(True, [], "ok")))
            stack.enter_context(mock.patch.object(reaper, "discover_and_pin_broker_json", return_value=(True, list(pinned), "ok")))
            stack.enter_context(mock.patch.object(reaper, "_verify_non_replaceable_dir_chain", return_value=(True, "ok")))
            stack.enter_context(mock.patch.object(reaper.os, "lstat", return_value=self._fake_sock_lstat(1000)))
            stack.enter_context(mock.patch.object(reaper, "close_pinned_broker_json"))
            stack.enter_context(mock.patch.object(reaper, "record_pending_retirements", return_value=(True, set(), "ok")))
            stack.enter_context(mock.patch.object(reaper, "remove_pending_retirements"))
            stack.enter_context(mock.patch.object(reaper, "sample_tree_idle", return_value=("idle", {100: 1}, [(100, 1, 1000)])))
            stack.enter_context(mock.patch.object(reaper, "has_live_claude_session", return_value=(False, "none")))
            stack.enter_context(mock.patch.object(reaper, "has_protected_codex_descendant", return_value=(False, "none")))
            stack.enter_context(mock.patch.object(reaper, "check_socket_idle", side_effect=["idle", "busy"]))
            stack.enter_context(mock.patch.object(reaper, "connect_and_verify_broker_socket", return_value=(fake_sock, "ok")))
            retire_mock = stack.enter_context(mock.patch.object(reaper, "_retire_pinned_records"))
            ok, detail = reaper.apply_shutdown_candidate(
                100, 1, ["node", "broker.mjs", "serve"], "unix:/tmp/b.sock", "/tmp/b.sock", {100: 1}, 1000, False, 0.1
            )
            self.assertFalse(ok)
            self.assertEqual(detail, "skip_pre_phase1_connected_socket_busy")
            retire_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
