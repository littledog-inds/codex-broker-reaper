#!/usr/bin/env python3
"""Report-only detector for idle detached openai-codex app-server-broker.mjs daemons.

Supports macOS and Linux (Python 3.9+, stdlib only).
Inspects only processes owned by the invoking user and never sends signals or
modifies plugin state files. Safe opt-in shutdown (--apply) is tracked in issue #5.
"""
import argparse
import ctypes
import datetime
import os
import platform
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time

MIN_AGE_SECONDS = 4 * 3600  # 4 hours
CPU_SAMPLE_SECONDS = 1.0
CPU_IDLE_DELTA_NS = 50_000_000  # 50ms in integer nanoseconds

PROC_PIDTBSDINFO = 3
PROC_PIDFDSOCKETINFO = 3
MACOS_SZOMB = 5
MACOS_SOCKET_FDINFO_SIZE = 792
MACOS_SOI_TYPE_OFFSET = 176
MACOS_SOI_FAMILY_OFFSET = 184
MACOS_SOI_QLEN_OFFSET = 194  # uint16 soi_qlen, uint16 soi_incqlen, uint16 soi_qlimit
MACOS_RUSAGE_INFO_V4 = 4
MACOS_RUSAGE_V4_SIZE = 296
MACOS_RI_USER_OFFSET = 16
MACOS_RI_SYS_OFFSET = 24
MACOS_RI_CHILD_USER_OFFSET = 96
MACOS_RI_CHILD_SYS_OFFSET = 104
MACOS_PIDPATHINFO_MAXSIZE = 4096

_NODE_EXE_RE = re.compile(r"^node(?:js)?(?:[._-]\d+(?:\.\d+)*)?$", re.IGNORECASE)


class _ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


_LIBPROC = None
_LIBSYSTEM = None
_MACH_TIMEBASE = None


def _get_macos_libs():
    global _LIBPROC, _LIBSYSTEM, _MACH_TIMEBASE
    if _LIBPROC is None:
        _LIBPROC = ctypes.CDLL("/usr/lib/libproc.dylib")
        _LIBSYSTEM = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

        class _Timebase(ctypes.Structure):
            _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]

        tb = _Timebase()
        if _LIBSYSTEM.mach_timebase_info(ctypes.byref(tb)) == 0 and tb.denom:
            _MACH_TIMEBASE = (tb.numer, tb.denom)
        else:
            _MACH_TIMEBASE = (1, 1)
    return _LIBPROC, _LIBSYSTEM, _MACH_TIMEBASE


def get_macos_proc_info(pid: int):
    """Return (uid, ppid, start_key, age_sec, cpu_ns_incl_children) via libproc."""
    libproc, _, (numer, denom) = _get_macos_libs()
    bsd = _ProcBsdInfo()
    if libproc.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bsd), ctypes.sizeof(bsd)) != ctypes.sizeof(bsd):
        return None
    ru_buf = ctypes.create_string_buffer(MACOS_RUSAGE_V4_SIZE)
    if libproc.proc_pid_rusage(pid, MACOS_RUSAGE_INFO_V4, ru_buf) != 0:
        return None
    raw = ru_buf.raw
    u_ticks = struct.unpack_from("@Q", raw, MACOS_RI_USER_OFFSET)[0]
    s_ticks = struct.unpack_from("@Q", raw, MACOS_RI_SYS_OFFSET)[0]
    cu_ticks = struct.unpack_from("@Q", raw, MACOS_RI_CHILD_USER_OFFSET)[0]
    cs_ticks = struct.unpack_from("@Q", raw, MACOS_RI_CHILD_SYS_OFFSET)[0]
    start_key = (bsd.pbi_start_tvsec, bsd.pbi_start_tvusec)
    age_sec = max(0, int(time.time() - bsd.pbi_start_tvsec))
    cpu_ns = ((u_ticks + s_ticks + cu_ticks + cs_ticks) * numer) // denom
    return (bsd.pbi_uid, bsd.pbi_ppid, start_key, age_sec, cpu_ns)


def get_macos_bsd_status(pid: int):
    libproc, _, _ = _get_macos_libs()
    bsd = _ProcBsdInfo()
    if libproc.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bsd), ctypes.sizeof(bsd)) != ctypes.sizeof(bsd):
        return None
    return bsd.pbi_status


def get_macos_proc_path(pid: int):
    libproc, _, _ = _get_macos_libs()
    buf = ctypes.create_string_buffer(MACOS_PIDPATHINFO_MAXSIZE)
    ret = libproc.proc_pidpath(pid, buf, MACOS_PIDPATHINFO_MAXSIZE)
    if ret <= 0:
        return None
    return buf.raw[:ret].decode("utf-8", errors="surrogateescape")


def get_macos_listener_qlen(pid: int, fd_num: int):
    """Return (soi_qlen, soi_incqlen) for a listening AF_UNIX stream socket via PROC_PIDFDSOCKETINFO."""
    libproc, _, _ = _get_macos_libs()
    buf = ctypes.create_string_buffer(MACOS_SOCKET_FDINFO_SIZE)
    if libproc.proc_pidfdinfo(pid, fd_num, PROC_PIDFDSOCKETINFO, buf, MACOS_SOCKET_FDINFO_SIZE) != MACOS_SOCKET_FDINFO_SIZE:
        return None
    raw = buf.raw
    soi_type = struct.unpack_from("@i", raw, MACOS_SOI_TYPE_OFFSET)[0]
    soi_family = struct.unpack_from("@i", raw, MACOS_SOI_FAMILY_OFFSET)[0]
    soi_qlen, soi_incqlen, soi_qlimit = struct.unpack_from("@HHH", raw, MACOS_SOI_QLEN_OFFSET)
    if soi_family != socket.AF_UNIX or soi_type != socket.SOCK_STREAM or soi_qlimit == 0:
        return None
    return (soi_qlen, soi_incqlen)


def get_linux_proc_info(pid: int):
    """Return (uid, ppid, start_ticks, age_sec, cpu_ns_incl_waited_children) from /proc/<pid>."""
    try:
        st = os.stat(f"/proc/{pid}")
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_sec = float(f.read().split()[0])
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) < 20:
        return None
    try:
        ppid = int(fields[1])
        utime = int(fields[11])
        stime = int(fields[12])
        cutime = int(fields[13])
        cstime = int(fields[14])
        start_ticks = int(fields[19])
        clk = os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError):
        return None
    cpu_ns = ((utime + stime + cutime + cstime) * 1_000_000_000) // int(clk)
    age_sec = max(0, int(uptime_sec - (start_ticks / float(clk))))
    return (st.st_uid, ppid, start_ticks, age_sec, cpu_ns)


def get_proc_info(pid: int):
    system = platform.system()
    if system == "Darwin":
        return get_macos_proc_info(pid)
    if system == "Linux":
        return get_linux_proc_info(pid)
    return None


def get_process_exe_path(pid: int):
    system = platform.system()
    if system == "Darwin":
        return get_macos_proc_path(pid)
    if system == "Linux":
        try:
            return os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return None
    return None


def linux_proc_is_restricted() -> bool:
    """Return True if ANY /proc mount entry has hidepid>0 (or if /proc mount cannot be verified)."""
    if platform.system() != "Linux":
        return False
    found_proc = False
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[1] == "/proc":
                    found_proc = True
                    for opt in parts[3].split(","):
                        if opt.startswith("hidepid="):
                            val = opt.split("=", 1)[1].strip().lower()
                            if val not in ("0", "off"):
                                return True
    except OSError:
        return True
    return not found_proc


def get_process_argv(pid: int):
    """Recover exact OS argument vector (preserving spaces in paths). Returns list[str] or None."""
    system = platform.system()
    if system == "Linux":
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read()
            if not raw:
                return None
            parts = raw.split(b"\x00")
            if parts and parts[-1] == b"":
                parts = parts[:-1]
            return [p.decode("utf-8", errors="surrogateescape") for p in parts]
        except OSError:
            return None

    if system == "Darwin":
        try:
            _, libsys, _ = _get_macos_libs()
            mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN=1, KERN_PROCARGS2=49
            size = ctypes.c_size_t(0)
            if libsys.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value < 4:
                return None
            buf = ctypes.create_string_buffer(size.value)
            if libsys.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
                return None
            data = buf.raw[: size.value]
            argc = int.from_bytes(data[:4], byteorder=sys.byteorder, signed=True)
            if argc <= 0 or argc > 4096:
                return None
            idx = data.find(b"\x00", 4)
            if idx == -1:
                return None
            while idx < len(data) and data[idx] == 0:
                idx += 1
            argv = []
            for _ in range(argc):
                end = data.find(b"\x00", idx)
                if end == -1:
                    return None
                argv.append(data[idx:end].decode("utf-8", errors="surrogateescape"))
                idx = end + 1
            return argv
        except Exception:
            return None

    return None


def list_all_process_edges() -> tuple:
    """Return (edges, incomplete) where edges is [(pid, ppid, uid)] across all visible procs."""
    system = platform.system()
    edges = []
    incomplete = False
    if system == "Linux":
        if linux_proc_is_restricted():
            incomplete = True
        try:
            entries = os.listdir("/proc")
        except OSError as exc:
            raise RuntimeError(f"Failed to enumerate /proc: {exc}") from exc
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            info = get_linux_proc_info(pid)
            if info:
                edges.append((pid, info[1], info[0]))
            elif os.path.exists(f"/proc/{pid}"):
                incomplete = True
        return (edges, incomplete)

    if system == "Darwin":
        try:
            out = subprocess.check_output(
                ["ps", "-axo", "pid=,ppid=,uid="],
                stderr=subprocess.PIPE,
            ).decode("utf-8", errors="surrogateescape")
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"Failed to enumerate processes via ps: {exc}") from exc
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit():
                edges.append((int(parts[0]), int(parts[1]), int(parts[2])))
        return (edges, False)

    raise RuntimeError(f"Unsupported POSIX platform: {system}")


def get_all_descendants(root_pid: int, edges: list) -> list:
    by_ppid = {}
    for pid, ppid, uid in edges:
        by_ppid.setdefault(ppid, []).append((pid, uid))
    result = []
    stack = [root_pid]
    seen = {root_pid}
    while stack:
        cur = stack.pop()
        for child_pid, child_uid in by_ppid.get(cur, []):
            if child_pid not in seen:
                seen.add(child_pid)
                result.append((child_pid, child_uid))
                stack.append(child_pid)
    return result


def _is_node_executable(name: str) -> bool:
    return bool(name and _NODE_EXE_RE.match(name))


def is_broker_argv(argv) -> bool:
    """Strictly match: node <path containing /openai-codex/>/scripts/app-server-broker.mjs serve ..."""
    if not argv or len(argv) < 3:
        return False
    if not _is_node_executable(os.path.basename(argv[0])):
        return False
    script = argv[1].replace("\\", "/")
    if not script.endswith("/scripts/app-server-broker.mjs"):
        return False
    if "/openai-codex/" not in script:
        return False
    return argv[2] == "serve"


def is_zombie(pid: int) -> bool:
    system = platform.system()
    if system == "Linux":
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
                raw = f.read()
        except OSError:
            return False
        rparen = raw.rfind(")")
        if rparen == -1:
            return False
        fields = raw[rparen + 2 :].split()
        return bool(fields) and fields[0] == "Z"
    if system == "Darwin":
        return get_macos_bsd_status(pid) == MACOS_SZOMB
    return False


def is_linux_kthread(pid: int) -> bool:
    if platform.system() != "Linux":
        return False
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return False
    rparen = raw.rfind(")")
    if rparen == -1:
        return False
    fields = raw[rparen + 2 :].split()
    if len(fields) < 7:
        return False
    try:
        return bool(int(fields[6]) & 0x00200000)
    except ValueError:
        return False


def is_pid_live(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return True


def find_lsof():
    return shutil.which("lsof") or ("/usr/sbin/lsof" if os.path.exists("/usr/sbin/lsof") else None)


def get_process_cwd(pid: int):
    system = platform.system()
    if system == "Linux":
        try:
            return os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            return None
    if system == "Darwin":
        lsof_bin = find_lsof()
        if not lsof_bin:
            return None
        try:
            raw = subprocess.check_output(
                [lsof_bin, "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                stderr=subprocess.DEVNULL,
            ).decode("utf-8", errors="surrogateescape")
        except subprocess.CalledProcessError:
            return None
        for line in raw.splitlines():
            if line.startswith("n") and len(line) > 1:
                return line[1:]
        return None
    return None


def _is_native_claude_path(path_str: str) -> bool:
    if not path_str:
        return False
    norm = path_str.replace("\\", "/")
    return os.path.basename(norm) == "claude" or "/claude/versions/" in norm


def _resolve_target_path(pid: int, entry_token: str):
    """Resolve a Node entry-point path in the target process's filesystem context."""
    system = platform.system()
    if system == "Linux":
        proc_root = f"/proc/{pid}/root"
        if os.path.isabs(entry_token):
            candidate = os.path.join(proc_root, entry_token.lstrip("/"))
        else:
            proc_cwd = get_process_cwd(pid)
            if not proc_cwd:
                return None
            candidate = os.path.join(proc_root, proc_cwd.lstrip("/"), entry_token)
        try:
            if not os.path.exists(candidate):
                return None
            return os.path.realpath(candidate)
        except OSError:
            return None

    candidate = entry_token
    if not os.path.isabs(entry_token):
        proc_cwd = get_process_cwd(pid)
        if not proc_cwd:
            return None
        candidate = os.path.join(proc_cwd, entry_token)
    try:
        if not os.path.exists(candidate):
            return None
        return os.path.realpath(candidate)
    except OSError:
        return None


def is_claude_session_argv(argv, pid: int) -> bool:
    """Return True if argv/exe identifies a Claude Code session (or indeterminate Node entry)."""
    if not argv or is_broker_argv(argv):
        return False
    if _is_native_claude_path(argv[0]):
        return True
    exe_path = get_process_exe_path(pid)
    if _is_native_claude_path(exe_path or ""):
        return True

    exe_argv0 = os.path.basename(argv[0])
    exe_kernel = os.path.basename(exe_path) if exe_path else ""
    if (_is_node_executable(exe_argv0) or _is_node_executable(exe_kernel)) and len(argv) >= 2:
        node_value_flags = {
            "-r", "--require", "--import", "--loader", "--experimental-loader",
            "-C", "--conditions", "--env-file", "--env-file-if-exists",
            "--redirect-warnings", "--diagnostic-dir", "--openssl-config",
            "--icu-data-dir", "--input-type", "--title", "--inspect-port",
            "--debug-port", "--cpu-prof-dir", "--cpu-prof-name", "--cpu-prof-interval",
            "--heap-prof-dir", "--heap-prof-name", "--heap-prof-interval",
            "--heapsnapshot-signal", "--max-http-header-size", "--dns-result-order",
            "--report-directory", "--report-filename", "--report-signal",
            "--test-name-pattern", "--test-reporter", "--test-reporter-destination",
            "--test-shard", "--watch-path", "--disable-warning",
        }
        node_bool_flags = {
            "--no-warnings", "--no-deprecation", "--throw-deprecation", "--trace-deprecation",
            "--trace-warnings", "--trace-uncaught", "--enable-source-maps", "--inspect",
            "--inspect-brk", "--experimental-vm-modules", "--experimental-strip-types",
            "--experimental-sqlite", "--no-experimental-fetch", "--preserve-symlinks",
            "--preserve-symlinks-main", "--frozen-intrinsics", "--disable-proto",
            "--zero-fill-buffers", "--pending-deprecation", "--disallow-code-generation-from-strings",
            "--test", "--watch", "--check", "-c", "--interactive", "-i",
        }
        entry_token = None
        i = 1
        while i < len(argv):
            tok = argv[i]
            if tok == "--":
                entry_token = argv[i + 1] if i + 1 < len(argv) else None
                break
            if tok in ("-e", "--eval", "-p", "--print"):
                return False
            if tok in node_value_flags:
                i += 2
                continue
            if tok in node_bool_flags or (tok.startswith("-") and "=" in tok):
                i += 1
                continue
            if tok.startswith("-"):
                return True
            entry_token = tok
            break

        if not entry_token:
            return False

        norm_raw = entry_token.replace("\\", "/")
        if os.path.basename(norm_raw) == "claude" or "/@anthropic-ai/claude-code/" in norm_raw:
            return True
        resolved = _resolve_target_path(pid, entry_token)
        if resolved is None:
            return True
        norm_real = resolved.replace("\\", "/")
        if os.path.basename(norm_real) == "claude" or "/@anthropic-ai/claude-code/" in norm_real:
            return True
    return False


def has_live_claude_session(euid: int, edges: list) -> tuple:
    for pid, _, uid in edges:
        if uid != euid:
            continue
        argv = get_process_argv(pid)
        if argv is None:
            if not is_pid_live(pid) or is_zombie(pid) or is_linux_kthread(pid):
                continue
            return (True, f"uninspectable_live_pid:{pid}")
        if is_claude_session_argv(argv, pid):
            return (True, f"live_claude_pid:{pid}")
    return (False, "none")


def extract_argv_flag(argv: list, flag: str):
    prefix = f"{flag}="
    for i, token in enumerate(argv):
        if token == flag and i + 1 < len(argv):
            return argv[i + 1]
        if token.startswith(prefix):
            return token[len(prefix) :]
    return None


def is_detached(ppid: int) -> bool:
    if ppid == 1:
        return True
    if platform.system() == "Linux":
        p_argv = get_process_argv(ppid)
        if p_argv and os.path.basename(p_argv[0]) == "systemd" and "--user" in p_argv[1:]:
            return True
    return False


def check_dependencies():
    system = platform.system()
    if system == "Darwin":
        if not find_lsof():
            raise RuntimeError("Required tool 'lsof' not found on macOS.")
    elif system == "Linux":
        if not shutil.which("ss"):
            raise RuntimeError("Required tool 'ss' (iproute2) not found on Linux.")
        if not os.path.isdir("/proc"):
            raise RuntimeError("/proc filesystem is unavailable.")
    else:
        raise RuntimeError(f"Unsupported platform: {system}")


def check_socket_idle(sock_path, broker_pid: int, euid: int, tree_pids=None) -> str:
    """Return 'idle', 'busy', or 'unknown' (fail-closed) for the broker's Unix socket."""
    if not sock_path:
        return "unknown"
    try:
        st = os.lstat(sock_path)
    except OSError:
        return "unknown"
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != euid:
        return "unknown"

    allowed_peer_pids = set(tree_pids) if tree_pids else {broker_pid}
    system = platform.system()
    if system == "Linux":
        ss_bin = shutil.which("ss")
        if not ss_bin:
            return "unknown"
        try:
            listen_out = subprocess.check_output(
                [ss_bin, "-xp", "state", "listening"],
                stderr=subprocess.DEVNULL,
            ).decode("utf-8", errors="surrogateescape")
            conn_out = subprocess.check_output(
                [ss_bin, "-xp", "state", "connected"],
                stderr=subprocess.DEVNULL,
            ).decode("utf-8", errors="surrogateescape")
        except subprocess.CalledProcessError:
            return "unknown"
        broker_owns_listener = False
        for line in listen_out.splitlines():
            if sock_path in line and f"pid={broker_pid}," in line:
                broker_owns_listener = True
                cols = line.split()
                if len(cols) >= 3 and cols[1].isdigit() and int(cols[1]) > 0:
                    return "busy"
        if not broker_owns_listener:
            return "unknown"
        for line in conn_out.splitlines():
            if sock_path in line:
                return "busy"
        return "idle"

    if system == "Darwin":
        lsof_bin = find_lsof()
        if not lsof_bin:
            return "unknown"
        try:
            raw_out = subprocess.check_output(
                [lsof_bin, "-nP", "-U", "-F", "pfdn"],
                stderr=subprocess.DEVNULL,
            ).decode("utf-8", errors="surrogateescape")
        except subprocess.CalledProcessError:
            return "unknown"

        addr_to_pids = {}
        broker_fds = []
        external_path_holder = False
        cur_pid = None
        cur_fd = None
        cur_dev = None
        for line in raw_out.splitlines():
            if not line:
                continue
            tag, val = line[0], line[1:]
            if tag == "p" and val.isdigit():
                cur_pid = int(val)
                cur_fd = None
                cur_dev = None
            elif tag == "f":
                cur_fd = val
                cur_dev = None
            elif tag == "d":
                cur_dev = val
                if cur_pid is not None and cur_dev:
                    addr_to_pids.setdefault(cur_dev, set()).add(cur_pid)
            elif tag == "n" and cur_pid is not None:
                if cur_pid == broker_pid:
                    broker_fds.append((cur_fd, cur_dev, val))
                elif sock_path in val:
                    external_path_holder = True

        if external_path_holder:
            return "busy"
        listener_entries = [(fd_str, dev, name) for fd_str, dev, name in broker_fds if name == sock_path]
        if len(listener_entries) == 0:
            return "unknown"
        if len(listener_entries) > 1:
            return "busy"

        listener_fd_str = listener_entries[0][0] or ""
        if not listener_fd_str.isdigit():
            return "unknown"
        qinfo = get_macos_listener_qlen(broker_pid, int(listener_fd_str))
        if qinfo is None:
            return "unknown"
        if qinfo[0] > 0 or qinfo[1] > 0:
            return "busy"

        for _, _, name in broker_fds:
            if name == sock_path:
                continue
            if "->" in name:
                peer_addr = name.split("->", 1)[1].strip()
                peer_pids = addr_to_pids.get(peer_addr, set())
                if not peer_pids or not peer_pids.issubset(allowed_peer_pids):
                    return "busy"
            elif sock_path in name:
                return "busy"
        return "idle"

    return "unknown"


def capture_tree_snapshot(broker_pid: int, expected_start_key, euid: int):
    edges, incomplete = list_all_process_edges()
    if incomplete:
        return ("incomplete_proc_visibility", {}, edges)
    b_info = get_proc_info(broker_pid)
    if not b_info or b_info[0] != euid or b_info[2] != expected_start_key:
        return ("changed", {}, edges)
    kids = get_all_descendants(broker_pid, edges)
    snap = {broker_pid: (b_info[2], b_info[4])}
    for k_pid, k_uid in kids:
        if k_uid != euid:
            return ("foreign_descendant", {}, edges)
        k_info = get_proc_info(k_pid)
        if not k_info or k_info[0] != euid:
            return ("changed", {}, edges)
        snap[k_pid] = (k_info[2], k_info[4])
    return ("ok", snap, edges)


def sample_tree_idle(broker_pid: int, expected_start_key, euid: int):
    st1, snap1, edges1 = capture_tree_snapshot(broker_pid, expected_start_key, euid)
    if st1 != "ok":
        return (st1, {}, edges1)

    time.sleep(CPU_SAMPLE_SECONDS)

    st2, snap2, edges2 = capture_tree_snapshot(broker_pid, expected_start_key, euid)
    if st2 != "ok":
        return (st2, {}, edges2)

    if set(snap1.keys()) != set(snap2.keys()):
        return ("changed", {}, edges2)

    total_cpu_delta_ns = 0
    for pid, (sk1, cpu1) in snap1.items():
        sk2, cpu2 = snap2[pid]
        if sk1 != sk2:
            return ("changed", {}, edges2)
        if cpu2 > cpu1:
            total_cpu_delta_ns += cpu2 - cpu1

    if total_cpu_delta_ns >= CPU_IDLE_DELTA_NS:
        return ("busy", {}, edges2)

    return ("idle", {pid: val[0] for pid, val in snap2.items()}, edges2)


def format_age(sec: int) -> str:
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days:
        return f"{days}d{hours:02d}h{mins:02d}m"
    return f"{hours:02d}:{mins:02d}:{secs:02d}"


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Report idle detached openai-codex app-server-broker.mjs candidates (read-only)."
    )
    ap.add_argument(
        "--min-age",
        type=int,
        default=MIN_AGE_SECONDS,
        help="Minimum broker age in seconds before reporting (default: 14400 = 4h).",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Explicit report-only flag (default behavior; kept for CLI compatibility).",
    )
    args = ap.parse_args()

    try:
        check_dependencies()
        euid = os.geteuid()
        initial_edges, _ = list_all_process_edges()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    candidates = []
    for pid, ppid, uid in initial_edges:
        if uid != euid or not is_detached(ppid):
            continue
        info = get_proc_info(pid)
        if not info or info[0] != euid or info[3] < args.min_age:
            continue
        argv = get_process_argv(pid)
        if is_broker_argv(argv):
            candidates.append((pid, info[2], info[3], argv))

    now = datetime.datetime.now().isoformat(timespec="seconds")
    reported = 0
    skipped = 0

    for b_pid, b_sk, b_age, argv in candidates:
        info = get_proc_info(b_pid)
        if not info or info[0] != euid or info[2] != b_sk:
            continue

        endpoint = extract_argv_flag(argv, "--endpoint") or ""
        sock_path = endpoint[len("unix:") :] if endpoint.startswith("unix:") else None

        tree_state, tree_start_keys, edges_after = sample_tree_idle(b_pid, b_sk, euid)
        if tree_state != "idle":
            print(f"[{now}] REPORT-ONLY skip broker PID={b_pid} age={format_age(b_age)} tree_state={tree_state}")
            skipped += 1
            continue

        tree_pid_set = set(tree_start_keys.keys())
        sock_state = check_socket_idle(sock_path, b_pid, euid, tree_pids=tree_pid_set)
        if sock_state != "idle":
            print(f"[{now}] REPORT-ONLY skip broker PID={b_pid} age={format_age(b_age)} socket_state={sock_state}")
            skipped += 1
            continue

        claude_blocked, claude_reason = has_live_claude_session(euid, edges_after)
        if claude_blocked:
            print(f"[{now}] REPORT-ONLY skip broker PID={b_pid} age={format_age(b_age)} reason={claude_reason}")
            skipped += 1
            continue

        kid_count = max(0, len(tree_start_keys) - 1)
        print(
            f"[{now}] REPORT-ONLY idle broker candidate PID={b_pid} "
            f"age={format_age(b_age)} kids={kid_count} sock={sock_path}"
        )
        reported += 1

    if reported == 0:
        print(
            f"[{now}] REPORT-ONLY 0 idle broker candidates found "
            f"(matched detached candidates={len(candidates)}, skipped={skipped})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
