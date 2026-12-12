"""Unit tests for scripts/reap-codex-brokers.py (stdlib only, cross-platform)."""
import importlib.util
import io
import os
import pathlib
import stat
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
                "f4",
                "d0xccc",
                "n->0xbbb",
            ]
        ).encode("utf-8")

        with mock.patch.object(reaper.platform, "system", return_value="Darwin"), mock.patch.object(
            reaper.os, "lstat", return_value=self._fake_sock_stat(501)
        ), mock.patch.object(reaper, "find_lsof", return_value="/usr/sbin/lsof"), mock.patch.object(
            reaper.subprocess, "check_output", return_value=lsof_idle
        ), mock.patch.object(
            reaper, "get_macos_listener_qlen", return_value=(0, 0)
        ):
            self.assertEqual(reaper.check_socket_idle(sock, 100, 501, tree_pids={100, 101}), "idle")
            # If peer 101 is outside the broker tree, treat socket as busy.
            self.assertEqual(reaper.check_socket_idle(sock, 100, 501, tree_pids={100}), "busy")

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


class TestLinuxSsSocketCheck(unittest.TestCase):
    def _fake_sock_stat(self, uid=1000):
        return os.stat_result((stat.S_IFSOCK | 0o600, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    def test_idle_busy_and_unknown_states(self):
        sock = "/tmp/cxc-1/broker.sock"
        listen_idle = f"u_str 0 511 {sock} 12345 * 0 users:((\"node\",pid=200,fd=18))\n".encode("utf-8")
        listen_queued = f"u_str 1 511 {sock} 12345 * 0 users:((\"node\",pid=200,fd=18))\n".encode("utf-8")
        conn_empty = b"Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        conn_active = f"u_str ESTAB 0 0 {sock} 12346 * 12347 users:((\"node\",pid=200,fd=19))\n".encode("utf-8")

        with mock.patch.object(reaper.platform, "system", return_value="Linux"), mock.patch.object(
            reaper.os, "lstat", return_value=self._fake_sock_stat(1000)
        ), mock.patch.object(reaper.shutil, "which", return_value="/usr/bin/ss"):
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_empty]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "idle")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_queued, conn_empty]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "busy")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_active]):
                self.assertEqual(reaper.check_socket_idle(sock, 200, 1000), "busy")
            with mock.patch.object(reaper.subprocess, "check_output", side_effect=[listen_idle, conn_empty]):
                self.assertEqual(reaper.check_socket_idle(sock, 999, 1000), "unknown")


if __name__ == "__main__":
    unittest.main()
