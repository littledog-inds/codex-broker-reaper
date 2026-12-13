#!/usr/bin/env python3
"""Detector and opt-in safe reaper for idle detached openai-codex app-server-broker.mjs daemons.

Supports macOS and Linux (Python 3.9+, stdlib only).
Report-only by default: inspects only processes owned by the invoking user and
never sends signals or modifies plugin state files unless --apply --best-effort-shutdown
is passed explicitly.
"""
import argparse
import base64
import contextlib
import ctypes
import datetime
import errno
import hashlib
import json
import math
import os
import platform
import posixpath
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

try:
    import pwd
except ImportError:  # pragma: no cover - Windows
    pwd = None

MIN_AGE_SECONDS = 4 * 3600  # 4 hours
CPU_SAMPLE_SECONDS = 1.0
CPU_IDLE_DELTA_NS = 50_000_000  # 50ms in integer nanoseconds
DEFAULT_GRACE_SECONDS = 5.0
DEFAULT_RPC_TIMEOUT_SECONDS = 5.0
MAX_BROKER_JSON_BYTES = 65536
MAX_PENDING_JOURNAL_BYTES = 1_048_576
MAX_RPC_REPLY_BYTES = 65536
MACOS_F_FULLFSYNC = 51
MACOS_ACL_TYPE_EXTENDED = 0x00000100
MACOS_ACL_EXTENDED_DENY = 2
MACOS_ACL_FIRST_ENTRY = 0
MACOS_ACL_NEXT_ENTRY = -1
LINUX_INIT_PID_NS_INO = 0xEFFFFFFC  # PROC_PID_INIT_INO (4026531836) in Linux include/linux/proc_ns.h

PROC_PIDTBSDINFO = 3
PROC_PIDFDSOCKETINFO = 3
MACOS_SZOMB = 5
MACOS_SOCKET_FDINFO_SIZE = 792
MACOS_SOI_PCB_OFFSET = 168  # uint64 soi_pcb (matches lsof DEVICE address)
MACOS_SOI_TYPE_OFFSET = 176
MACOS_SOI_FAMILY_OFFSET = 184
MACOS_SOI_QLEN_OFFSET = 194  # uint16 soi_qlen, uint16 soi_incqlen, uint16 soi_qlimit
MACOS_UNSI_CONN_PCB_OFFSET = 272  # uint64 unsi_conn_pcb (peer AF_UNIX soi_pcb)
MACOS_KINFO_PROC_SIZE = 648  # 64-bit Darwin struct kinfo_proc
MACOS_KINFO_PSTAT_OFFSET = 36  # uint8 kp_proc.p_stat (MACOS_SZOMB == 5)
MACOS_KINFO_PID_OFFSET = 40  # int32 kp_proc.p_pid
MACOS_RUSAGE_INFO_V4 = 4
MACOS_RUSAGE_V4_SIZE = 296
MACOS_RI_USER_OFFSET = 16
MACOS_RI_SYS_OFFSET = 24
MACOS_RI_CHILD_USER_OFFSET = 96
MACOS_RI_CHILD_SYS_OFFSET = 104
MACOS_PIDPATHINFO_MAXSIZE = 4096
MACOS_SOL_LOCAL = 0
MACOS_LOCAL_PEERCRED = 0x001
MACOS_LOCAL_PEERPID = 0x002
LINUX_SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)

_NODE_EXE_RE = re.compile(r"^node(?:js)?(?:[._-]\d+(?:\.\d+)*)?$", re.IGNORECASE)
_CODEX_EXE_RE = re.compile(
    r"^codex(?:\.exe|[._-](?:aarch64|arm64|x86_64|x64|darwin|linux|win32|musl|gnu|\d+).*?)?$",
    re.IGNORECASE,
)
_CODEX_STANDALONE_EXE_RE = re.compile(
    r"^codex[._-](?:exec|tui|cli)(?:\.exe|[._-].*)?$",
    re.IGNORECASE,
)
_CODEX_VALUE_FLAGS = {
    "-c", "--config", "-m", "--model", "-p", "--profile", "-s", "--sandbox",
    "-a", "--ask-for-approval", "-C", "--cd", "--add-dir", "-i", "--image",
    "--local-provider", "--oss-provider", "--enable", "--disable",
    "--output-schema", "-o", "--output-last-message", "--color",
}
_CODEX_BOOL_FLAGS = {
    "--full-auto", "--dangerously-bypass-approvals-and-sandbox", "--search",
    "--oss", "--no-alt-screen", "--json", "--skip-git-repo-check",
}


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
_LIBSYSTEM_ERRNO = None
_MACH_TIMEBASE = None


def _get_macos_libs():
    global _LIBPROC, _LIBSYSTEM, _LIBSYSTEM_ERRNO, _MACH_TIMEBASE
    if _LIBPROC is None:
        _LIBPROC = ctypes.CDLL("/usr/lib/libproc.dylib")
        _LIBSYSTEM = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        _LIBSYSTEM_ERRNO = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)

        class _Timebase(ctypes.Structure):
            _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]

        tb = _Timebase()
        if _LIBSYSTEM.mach_timebase_info(ctypes.byref(tb)) == 0 and tb.denom:
            _MACH_TIMEBASE = (tb.numer, tb.denom)
        else:
            _MACH_TIMEBASE = (1, 1)
    return _LIBPROC, _LIBSYSTEM, _MACH_TIMEBASE


def _verify_fd_no_macos_acl(fd: int, label: str) -> None:
    """Fail closed on macOS if fd has any non-DENY extended ACL entry or if ACL retrieval fails.

    Deny-only entries (ACL_EXTENDED_DENY, such as macOS's default 'group:everyone deny delete'
    on user home directories) only restrict access and cannot grant write/delete/replace rights.
    """
    if platform.system() != "Darwin":
        return
    _get_macos_libs()
    libsys = _LIBSYSTEM_ERRNO
    if libsys is None:
        raise OSError(f"macOS libSystem unavailable for ACL check: {label}")
    acl_get_fd_np = libsys.acl_get_fd_np
    acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    acl_get_fd_np.restype = ctypes.c_void_p
    acl_get_entry = libsys.acl_get_entry
    acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    acl_get_entry.restype = ctypes.c_int
    acl_get_tag_type = libsys.acl_get_tag_type
    acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    acl_get_tag_type.restype = ctypes.c_int
    acl_free = libsys.acl_free
    acl_free.argtypes = [ctypes.c_void_p]
    acl_free.restype = ctypes.c_int

    ctypes.set_errno(0)
    acl = acl_get_fd_np(fd, MACOS_ACL_TYPE_EXTENDED)
    if not acl:
        err = ctypes.get_errno()
        if err == errno.ENOENT:
            return
        raise OSError(err, f"macOS acl_get_fd_np failed on {label}")
    try:
        entry = ctypes.c_void_p()
        entry_id = MACOS_ACL_FIRST_ENTRY
        while acl_get_entry(acl, entry_id, ctypes.byref(entry)) == 0:
            tag = ctypes.c_int(0)
            if acl_get_tag_type(entry, ctypes.byref(tag)) != 0 or tag.value != MACOS_ACL_EXTENDED_DENY:
                raise OSError(f"macOS extended non-DENY ACL entry (tag={tag.value}) present on {label}")
            entry_id = MACOS_ACL_NEXT_ENTRY
    finally:
        acl_free(acl)


def get_macos_boot_session_uuid():
    """Return macOS kern.bootsessionuuid string via sysctlbyname, or None."""
    try:
        _, libsys, _ = _get_macos_libs()
        sysctlbyname = libsys.sysctlbyname
        sysctlbyname.argtypes = [
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        sysctlbyname.restype = ctypes.c_int
        size = ctypes.c_size_t(0)
        if (
            sysctlbyname(b"kern.bootsessionuuid", None, ctypes.byref(size), None, 0) != 0
            or size.value <= 1
            or size.value > 256
        ):
            return None
        buf = ctypes.create_string_buffer(size.value)
        if sysctlbyname(b"kern.bootsessionuuid", buf, ctypes.byref(size), None, 0) != 0:
            return None
        val = buf.value.decode("utf-8", errors="replace").strip()
        return val or None
    except Exception:
        return None


def get_macos_machine_uuid():
    """Return stable macOS hardware host UUID via libSystem gethostuuid(), or None."""
    try:
        _, libsys, _ = _get_macos_libs()

        class _Timespec(ctypes.Structure):
            _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]

        gethostuuid = libsys.gethostuuid
        gethostuuid.argtypes = [ctypes.c_char_p, ctypes.POINTER(_Timespec)]
        gethostuuid.restype = ctypes.c_int
        buf = ctypes.create_string_buffer(16)
        ts = _Timespec(0, 0)
        if gethostuuid(buf, ctypes.byref(ts)) != 0:
            return None
        raw = buf.raw
        if not any(raw):
            return None
        return raw.hex()
    except Exception:
        return None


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


MACOS_CS_OPS_STATUS = 0
MACOS_CS_OPS_IDENTITY = 11
MACOS_CS_OPS_TEAMID = 14
MACOS_CS_VALID = 0x00000001
MACOS_CS_ADHOC = 0x00000002
MACOS_CS_LINKER_SIGNED = 0x00020000
MACOS_CS_PLATFORM_BINARY = 0x04000000
MACOS_ANTHROPIC_TEAM_ID = "Q6L2SF6YDW"


def _get_macos_codesign_info(pid: int):
    """Return (status_flags, signing_id, team_id_or_None) from XNU csops(), or None on failure."""
    try:
        _, libsys, _ = _get_macos_libs()
        csops = libsys.csops
        csops.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_void_p, ctypes.c_size_t]
        csops.restype = ctypes.c_int
        st_val = ctypes.c_uint32(0)
        if csops(pid, MACOS_CS_OPS_STATUS, ctypes.byref(st_val), ctypes.sizeof(st_val)) != 0:
            return None

        def _read_blob_str(op: int):
            buf = ctypes.create_string_buffer(1024)
            if csops(pid, op, buf, len(buf)) != 0:
                return None
            _, length = struct.unpack_from(">II", buf.raw, 0)
            if length < 9 or length > len(buf):
                return None
            val = buf.raw[8:length].split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
            return val or None

        ident = _read_blob_str(MACOS_CS_OPS_IDENTITY)
        if not ident:
            return None
        team = _read_blob_str(MACOS_CS_OPS_TEAMID)
        return (int(st_val.value), ident, team)
    except Exception:
        return None


def _inspect_macos_unix_stream_fd(pid: int, fd_num: int) -> tuple:
    """Inspect a macOS FD via PROC_PIDFDSOCKETINFO.

    Returns:
      ('listener', (soi_qlen, soi_incqlen), soi_pcb, unsi_conn_pcb) for a verified listening AF_UNIX stream,
      ('connected', (0, 0), soi_pcb, unsi_conn_pcb) for a verified non-listening AF_UNIX stream (soi_qlimit == 0),
      ('error', None, 0, 0) if proc_pidfdinfo fails or the FD is not an AF_UNIX stream socket.
    """
    libproc, _, _ = _get_macos_libs()
    buf = ctypes.create_string_buffer(MACOS_SOCKET_FDINFO_SIZE)
    if libproc.proc_pidfdinfo(pid, fd_num, PROC_PIDFDSOCKETINFO, buf, MACOS_SOCKET_FDINFO_SIZE) != MACOS_SOCKET_FDINFO_SIZE:
        return ("error", None, 0, 0)
    raw = buf.raw
    soi_pcb = struct.unpack_from("@Q", raw, MACOS_SOI_PCB_OFFSET)[0]
    soi_type = struct.unpack_from("@i", raw, MACOS_SOI_TYPE_OFFSET)[0]
    soi_family = struct.unpack_from("@i", raw, MACOS_SOI_FAMILY_OFFSET)[0]
    soi_qlen, soi_incqlen, soi_qlimit = struct.unpack_from("@HHH", raw, MACOS_SOI_QLEN_OFFSET)
    unsi_conn_pcb = struct.unpack_from("@Q", raw, MACOS_UNSI_CONN_PCB_OFFSET)[0]
    if soi_family != socket.AF_UNIX or soi_type != socket.SOCK_STREAM:
        return ("error", None, 0, 0)
    if soi_qlimit == 0:
        return ("connected", (0, 0), soi_pcb, unsi_conn_pcb)
    return ("listener", (soi_qlen, soi_incqlen), soi_pcb, unsi_conn_pcb)


def get_macos_listener_qlen(pid: int, fd_num: int):
    """Return (soi_qlen, soi_incqlen) for a listening AF_UNIX stream socket via PROC_PIDFDSOCKETINFO."""
    kind, qinfo, _, _ = _inspect_macos_unix_stream_fd(pid, fd_num)
    return qinfo if kind == "listener" else None


def _get_macos_kinfo_pstat(pid: int):
    """Return kp_proc.p_stat via in-process sysctl(KERN_PROC_PID) on 64-bit macOS, or None."""
    try:
        _, libsys, _ = _get_macos_libs()
        mib = (ctypes.c_int * 4)(1, 14, 1, pid)  # CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1
        size = ctypes.c_size_t(MACOS_KINFO_PROC_SIZE)
        buf = ctypes.create_string_buffer(MACOS_KINFO_PROC_SIZE)
        if libsys.sysctl(mib, 4, buf, ctypes.byref(size), None, 0) != 0:
            return None
        if size.value != MACOS_KINFO_PROC_SIZE:
            return None
        kp_pid = struct.unpack_from("@i", buf.raw, MACOS_KINFO_PID_OFFSET)[0]
        if kp_pid != pid:
            return None
        return int(buf.raw[MACOS_KINFO_PSTAT_OFFSET])
    except Exception:
        return None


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


def _parse_macos_procargs2(data: bytes, include_env: bool = False):
    """Parse raw KERN_PROCARGS2 buffer into (argv, env_dict). Skips env decoding unless include_env=True."""
    if len(data) < 4:
        return (None, {})
    argc = int.from_bytes(data[:4], byteorder=sys.byteorder, signed=True)
    if argc <= 0 or argc > 4096:
        return (None, {})
    idx = data.find(b"\x00", 4)
    if idx == -1:
        return (None, {})
    while idx < len(data) and data[idx] == 0:
        idx += 1
    argv = []
    for _ in range(argc):
        end = data.find(b"\x00", idx)
        if end == -1:
            return (None, {})
        argv.append(data[idx:end].decode("utf-8", errors="surrogateescape"))
        idx = end + 1
    if not include_env:
        return (argv, {})
    env = {}
    while idx < len(data):
        if data[idx] == 0:
            idx += 1
            continue
        end = data.find(b"\x00", idx)
        if end == -1:
            break
        entry = data[idx:end].decode("utf-8", errors="surrogateescape")
        idx = end + 1
        if "=" in entry:
            k, v = entry.split("=", 1)
            if k:
                env[k] = v
    return (argv, env)


def _parse_macos_procargs2_exec_path(data: bytes):
    """Extract kernel-recorded exec_path at offset 4 of a raw KERN_PROCARGS2 buffer."""
    if not data or len(data) < 5:
        return None
    end = data.find(b"\x00", 4)
    if end <= 4:
        return None
    path = data[4:end].decode("utf-8", errors="surrogateescape")
    return path or None


def _read_macos_procargs2_raw(pid: int):
    """Return raw KERN_PROCARGS2 bytes on macOS, or None."""
    try:
        _, libsys, _ = _get_macos_libs()
        mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN=1, KERN_PROCARGS2=49
        size = ctypes.c_size_t(0)
        if libsys.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value < 4:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if libsys.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
            return None
        return buf.raw[: size.value]
    except Exception:
        return None


def _read_macos_procargs2_exec_path(pid: int):
    return _parse_macos_procargs2_exec_path(_read_macos_procargs2_raw(pid))


def _read_macos_procargs2(pid: int, include_env: bool = False):
    """Return (argv, env_dict) from KERN_PROCARGS2 on macOS, or (None, {})."""
    raw = _read_macos_procargs2_raw(pid)
    if raw is None:
        return (None, {})
    return _parse_macos_procargs2(raw, include_env=include_env)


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
        argv, _ = _read_macos_procargs2(pid, include_env=False)
        return argv

    return None


def get_process_env(pid: int):
    """Return environment dict for a same-user process, or None if unreadable."""
    system = platform.system()
    if system == "Linux":
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                raw = f.read()
        except OSError:
            return None
        env = {}
        for item in raw.split(b"\x00"):
            if not item or b"=" not in item:
                continue
            k, v = item.split(b"=", 1)
            key = k.decode("utf-8", errors="surrogateescape")
            if key:
                env[key] = v.decode("utf-8", errors="surrogateescape")
        return env

    if system == "Darwin":
        argv, env = _read_macos_procargs2(pid, include_env=True)
        if argv is None:
            return None
        return env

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


def _strip_linux_deleted_suffix(path_str: str) -> str:
    if path_str and platform.system() == "Linux" and path_str.endswith(" (deleted)"):
        return path_str[: -len(" (deleted)")]
    return path_str


def _exe_basename(path_str: str) -> str:
    if not path_str:
        return ""
    norm = _strip_linux_deleted_suffix(path_str).replace("\\", "/")
    return os.path.basename(norm)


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
        if not fields or fields[0] != "Z":
            return False
        # On Linux, a thread-group leader can become 'Z' after pthread_exit() while sibling
        # threads are still alive. Require Threads: 1 before treating the whole process as dead.
        try:
            with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as sf:
                for line in sf:
                    if line.startswith("Threads:"):
                        return line.split(":", 1)[1].strip() == "1"
        except OSError:
            return False
        return False
    if system == "Darwin":
        st = get_macos_bsd_status(pid)
        if st == MACOS_SZOMB:
            return True
        if st is None:
            # On macOS XNU, proc_pidinfo(PROC_PIDTBSDINFO) returns 0 for zombie processes;
            # query kp_proc.p_stat directly via in-process sysctl(KERN_PROC_PID) (no subprocess).
            return _get_macos_kinfo_pstat(pid) == MACOS_SZOMB
        return False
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
    norm = _strip_linux_deleted_suffix(path_str).replace("\\", "/")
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


_PLUGIN_ACTIVE_BASENAMES = {
    "session-lifecycle-hook.mjs",
    "stop-review-gate-hook.mjs",
    "codex-companion.mjs",
}


def _is_active_codex_plugin_script(norm_path: str) -> bool:
    return os.path.basename(norm_path) in _PLUGIN_ACTIVE_BASENAMES


_NODE_VALUE_FLAGS = {
    "-r", "--require", "--import", "--loader", "--experimental-loader",
    "-C", "--conditions", "--env-file", "--env-file-if-exists",
    "--redirect-warnings", "--diagnostic-dir", "--openssl-config",
    "--icu-data-dir", "--input-type", "--title", "--inspect-port",
    "--debug-port", "--cpu-prof-dir", "--cpu-prof-name", "--cpu-prof-interval",
    "--heap-prof-dir", "--heap-prof-name", "--heap-prof-interval",
    "--heapsnapshot-signal", "--max-http-header-size", "--dns-result-order",
    "--report-directory", "--report-filename", "--report-signal",
    "--test-name-pattern", "--test-reporter", "--test-reporter-destination",
    "--test-shard", "--watch-path", "--disable-warning", "--disable-proto",
}
_NODE_BOOL_FLAGS = {
    "--no-warnings", "--no-deprecation", "--throw-deprecation", "--trace-deprecation",
    "--trace-warnings", "--trace-uncaught", "--enable-source-maps", "--inspect",
    "--inspect-brk", "--experimental-vm-modules", "--experimental-strip-types",
    "--experimental-sqlite", "--no-experimental-fetch", "--preserve-symlinks",
    "--preserve-symlinks-main", "--frozen-intrinsics",
    "--zero-fill-buffers", "--pending-deprecation", "--disallow-code-generation-from-strings",
    "--test", "--watch", "--check", "-c", "--interactive", "-i",
}


def _find_node_entry_index(argv):
    """Return ('ok', index) for Node script entrypoint, ('none', None), or ('unknown_flag', None)."""
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            return ("ok", i + 1) if i + 1 < len(argv) else ("none", None)
        if tok in ("-e", "--eval", "-p", "--print"):
            return ("none", None)
        if tok in _NODE_VALUE_FLAGS:
            i += 2
            continue
        if tok in _NODE_BOOL_FLAGS or (tok.startswith("-") and "=" in tok):
            i += 1
            continue
        if tok.startswith("-"):
            return ("unknown_flag", None)
        return ("ok", i)
    return ("none", None)


def is_claude_session_argv(argv, pid: int, exe_path=None) -> bool:
    """Return True if argv/exe identifies a Claude Code session (or indeterminate Node entry)."""
    if not argv or is_broker_argv(argv):
        return False
    if _is_native_claude_path(argv[0]):
        return True
    if exe_path is None:
        exe_path = get_process_exe_path(pid)
    if _is_native_claude_path(exe_path or ""):
        return True

    exe_argv0 = os.path.basename(argv[0])
    exe_kernel = _exe_basename(exe_path) if exe_path else ""
    if (_is_node_executable(exe_argv0) or _is_node_executable(exe_kernel)) and len(argv) >= 2:
        status, idx = _find_node_entry_index(argv)
        if status == "unknown_flag":
            return True
        if status != "ok" or idx is None:
            return False
        entry_token = argv[idx]

        norm_raw = entry_token.replace("\\", "/")
        if (
            os.path.basename(norm_raw) == "claude"
            or "/@anthropic-ai/claude-code/" in norm_raw
            or _is_active_codex_plugin_script(norm_raw)
        ):
            return True
        resolved = _resolve_target_path(pid, entry_token)
        if resolved is None:
            return True
        norm_real = resolved.replace("\\", "/")
        if (
            os.path.basename(norm_real) == "claude"
            or "/@anthropic-ai/claude-code/" in norm_real
            or _is_active_codex_plugin_script(norm_real)
        ):
            return True
    return False


_SYSTEMD_USER_BINARIES = frozenset({"/usr/lib/systemd/systemd", "/lib/systemd/systemd"})


def _read_linux_proc_comm(pid: int):
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return None


def _linux_proc_in_user_init_scope(pid: int, euid: int) -> bool:
    """Return True if /proc/<pid>/cgroup v2 places pid in exact systemd user@<euid>.service/init.scope."""
    expected = f"0::/user.slice/user-{euid}.slice/user@{euid}.service/init.scope"
    try:
        with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.rstrip("\n") == expected:
                    return True
    except OSError:
        return False
    return False


def _get_linux_systemd_user_main_pid(euid: int):
    """Return authoritative MainPID for systemd user@<euid>.service, or None if unavailable."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return None
    try:
        res = subprocess.run(
            [systemctl, "show", "-p", "MainPID", "--value", f"user@{euid}.service"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    val = res.stdout.strip()
    if val.isdigit():
        mpid = int(val)
        return mpid if mpid > 1 else None
    return None


def _is_linux_systemd_user_manager(pid: int, ppid: int, argv, euid: int, main_pid) -> bool:
    return (
        main_pid is not None
        and pid == main_pid
        and ppid == 1
        and bool(argv)
        and argv[0] in _SYSTEMD_USER_BINARIES
        and "--user" in argv[1:]
        and _read_linux_proc_comm(pid) == "systemd"
        and _linux_proc_in_user_init_scope(pid, euid)
    )


def _is_linux_non_dumpable_system_proc(
    pid: int, ppid: int, argv: list, euid: int, ppid_map: dict, main_pid
) -> bool:
    """Return True only for systemd's verified user@<euid>.service manager or its (sd-pam) worker.

    On systemd Linux hosts, `systemd --user` and its `(sd-pam)` worker run under the user's UID with
    PR_SET_DUMPABLE=0 / elevated capabilities from user@.service, making `/proc/<pid>/exe` return
    EACCES. Verifying PID against systemd's authoritative `MainPID` and exact cgroup v2 `init.scope`
    prevents false-positive `uninspectable_live_exe` vetoes while keeping all other processes fail-closed.
    """
    if platform.system() != "Linux":
        return False
    if _is_linux_systemd_user_manager(pid, ppid, argv, euid, main_pid):
        return True
    if (
        bool(argv)
        and argv[0] == "(sd-pam)"
        and all(tok == "" for tok in argv[1:])
        and _read_linux_proc_comm(pid) == "(sd-pam)"
        and _linux_proc_in_user_init_scope(pid, euid)
        and ppid in ppid_map
    ):
        parent_argv = get_process_argv(ppid)
        if _is_linux_systemd_user_manager(ppid, ppid_map[ppid], parent_argv, euid, main_pid):
            return True
    return False


# Positively identified non-runtime macOS binaries that routinely auto-update in place
# (leaving running instances with proc_pidpath() == ENOENT while XNU retains their code signature).
# Maps (Apple Developer Team ID, signing identifier) -> allowed launch-path basenames (None = any non-runtime).
_MACOS_KNOWN_NON_RUNTIME_SIGNATURES = {
    ("MXGJJ98X76", "com.valvesoftware.steam"): frozenset({"ipcserver", "steam_osx"}),
    ("EQHXZ8M8AV", "cli"): frozenset({"agy"}),
}
_MACOS_APPLE_INTERPRETER_TOKENS = (
    "sh", "bash", "zsh", "csh", "tcsh", "ksh", "python", "perl", "ruby", "osascript", "awk", "swift",
)


def _is_macos_verified_non_claude_unlinked_proc(pid: int, argv: list) -> bool:
    """Return True iff XNU kernel csops() proves an unlinked macOS binary is a known non-runtime binary.

    When a running macOS binary is replaced in place, proc_pidpath() returns ENOENT even though XNU
    retains its immutable code-signing status, signing ID, and Apple Developer Team ID. Restrict
    exemptions strictly to positively identified non-runtime binaries (never arbitrary third-party
    signed runtimes such as Electron/Node wrappers) and verify ELECTRON_RUN_AS_NODE is absent.
    """
    if platform.system() != "Darwin":
        return False
    cs_info = _get_macos_codesign_info(pid)
    if cs_info is None:
        return False
    status_flags, ident, team = cs_info
    if (status_flags & MACOS_CS_VALID) == 0:
        return False
    if (status_flags & (MACOS_CS_ADHOC | MACOS_CS_LINKER_SIGNED)) != 0:
        return False
    ident_low = ident.lower()
    if any(tok in ident_low for tok in ("claude", "anthropic", "node", "codex", "electron")):
        return False
    launch_path = _read_macos_procargs2_exec_path(pid)
    if not launch_path:
        return False
    launch_base = os.path.basename(launch_path.replace("\\", "/")).lower()
    if _is_native_claude_path(launch_path) or _is_node_executable(launch_base):
        return False
    allowed_bases = _MACOS_KNOWN_NON_RUNTIME_SIGNATURES.get((team, ident))
    if allowed_bases is not None:
        if launch_base not in allowed_bases:
            return False
    elif (status_flags & MACOS_CS_PLATFORM_BINARY) != 0 and ident.startswith("com.apple."):
        tail = ident.rsplit(".", 1)[-1].lower()
        if any(tok == tail or tok == launch_base for tok in _MACOS_APPLE_INTERPRETER_TOKENS):
            return False
    else:
        return False
    env = get_process_env(pid)
    if env is None or env.get("ELECTRON_RUN_AS_NODE"):
        return False
    if is_claude_session_argv(argv, pid, exe_path=launch_path):
        return False
    for tok in argv:
        norm_tok = tok.replace("\\", "/").lower()
        if (
            "/@anthropic-ai/claude-code/" in norm_tok
            or os.path.basename(norm_tok) in _PLUGIN_ACTIVE_BASENAMES
        ):
            return False
    return True


def has_live_claude_session(euid: int, edges: list) -> tuple:
    edges = list(edges)
    ppid_map = {pid: ppid for pid, ppid, _ in edges}
    systemd_main_pid_loaded = False
    systemd_main_pid = None
    for pid, ppid, uid in edges:
        if uid != euid:
            continue
        argv = get_process_argv(pid)
        if argv is None:
            if not is_pid_live(pid) or is_zombie(pid) or is_linux_kthread(pid):
                continue
            return (True, f"uninspectable_live_pid:{pid}")
        exe_path = get_process_exe_path(pid)
        if not exe_path:
            if not is_pid_live(pid) or is_zombie(pid) or is_linux_kthread(pid):
                continue
            if platform.system() == "Darwin":
                launch_path = _read_macos_procargs2_exec_path(pid) or ""
                if is_claude_session_argv(argv, pid, exe_path=launch_path):
                    return (True, f"live_claude_pid:{pid}")
                if _is_macos_verified_non_claude_unlinked_proc(pid, argv):
                    continue
                return (True, f"uninspectable_live_exe:{pid}")
            if platform.system() == "Linux" and not systemd_main_pid_loaded:
                systemd_main_pid = _get_linux_systemd_user_main_pid(euid)
                systemd_main_pid_loaded = True
            if not _is_linux_non_dumpable_system_proc(pid, ppid, argv, euid, ppid_map, systemd_main_pid):
                return (True, f"uninspectable_live_exe:{pid}")
            exe_path = ""
        if is_claude_session_argv(argv, pid, exe_path=exe_path):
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


def _list_linux_socket_inodes(pid: int):
    """Return set[int] of socket:[<inode>] FDs held by pid on Linux, or None if unreadable."""
    fd_dir = f"/proc/{pid}/fd"
    try:
        entries = os.listdir(fd_dir)
    except OSError:
        return None
    inodes = set()
    for name in entries:
        link_path = os.path.join(fd_dir, name)
        try:
            target = os.readlink(link_path)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if target.startswith("socket:[") and target.endswith("]"):
            ino_str = target[len("socket:[") : -1]
            if ino_str.isdigit():
                inodes.add(int(ino_str))
            else:
                return None
    return inodes


def _verify_linux_broker_socket_fds(
    broker_pid: int,
    listener_inodes: set,
    conn_out: str,
    allowed_peer_pids: set,
    allowed_extra_broker_inodes=None,
) -> str:
    """Cross-check all Linux broker socket FDs against ss inventory to catch cross-netns clients."""
    try:
        if os.readlink(f"/proc/{broker_pid}/ns/net") != os.readlink("/proc/self/ns/net"):
            return "unknown"
    except OSError:
        return "unknown"

    broker_inodes = _list_linux_socket_inodes(broker_pid)
    if broker_inodes is None:
        return "unknown"

    tree_inodes_by_pid = {broker_pid: broker_inodes}
    tree_inodes = set(broker_inodes)
    for member_pid in allowed_peer_pids:
        if member_pid == broker_pid:
            continue
        m_inodes = _list_linux_socket_inodes(member_pid)
        if m_inodes is None:
            return "unknown"
        tree_inodes_by_pid[member_pid] = m_inodes
        tree_inodes.update(m_inodes)

    # Map local_ino -> (peer_ino, holder_pids_set) from ss -xp state connected for anonymous socketpairs.
    anon_conn_re = re.compile(
        r"^u_(?:str|dgr|seq)\s+\S+\s+\d+\s+\d+\s+\*\s+(?P<lino>\d+)\s+\*\s+(?P<pino>\d+)(?:\s+(?P<proc>users:\(.*\)))?\s*$"
    )
    pid_extract_re = re.compile(r"\bpid=(\d+)(?:,|\))")
    anon_peers = {}
    ino_holders = {}
    for line in conn_out.splitlines():
        m = anon_conn_re.match(line)
        if m:
            lino = int(m.group("lino"))
            pino = int(m.group("pino"))
            proc_col = m.group("proc") or ""
            holders = {int(x) for x in pid_extract_re.findall(proc_col)}
            anon_peers[lino] = pino
            ino_holders.setdefault(lino, set()).update(holders)

    extra_ok = set(allowed_extra_broker_inodes) if allowed_extra_broker_inodes else set()
    for ino in broker_inodes:
        if ino in listener_inodes or ino in extra_ok:
            continue
        peer_ino = anon_peers.get(ino)
        if peer_ino is not None and peer_ino != 0 and peer_ino in tree_inodes:
            local_holders = ino_holders.get(ino, set())
            peer_holders = ino_holders.get(peer_ino, set())
            # Verify ss resolved broker_pid on local end, tree members on peer end, and no other
            # inspectable process holds either end. (Note: unprivileged ss -p cannot inspect /proc/<pid>/fd
            # of other-UID or non-dumpable processes; named broker.sock clients are caught directly via
            # broker_pid's own FDs regardless of client UID.)
            if (
                broker_pid not in local_holders
                or not local_holders.issubset(allowed_peer_pids)
                or not peer_holders
                or not peer_holders.issubset(allowed_peer_pids)
                or not any(peer_ino in tree_inodes_by_pid.get(hp, set()) for hp in peer_holders)
            ):
                return "busy"
            continue
        return "unknown"
    return "idle"


def _is_codex_app_server_pid(pid: int) -> bool:
    """Return True iff pid is positively identified as a `codex app-server` backend child (native or Node wrapper)."""
    exe = get_process_exe_path(pid)
    argv = get_process_argv(pid)
    if not exe or not argv:
        return False
    if _codex_args_start_index(argv, exe_path=exe) is None:
        return False
    return not is_protected_codex_argv(argv, exe_path=exe)


def check_socket_idle(
    sock_path,
    broker_pid: int,
    euid: int,
    tree_pids=None,
    reaper_sock=None,
    timeout: float = 5.0,
    out_reaper_broker_inos=None,
    retired_reaper_inos=None,
) -> str:
    """Return 'idle', 'busy', or 'unknown' (fail-closed) for the broker's Unix socket.

    When reaper_sock is supplied (the reaper's own already-peer-verified AF_UNIX client socket),
    tolerates ONLY that exact single reaper connection (positively correlated accepted FD with
    zero backlog) and rejects any other client or backlog entry.
    """
    if not sock_path or not sock_path.startswith("/") or "\x00" in sock_path:
        return "unknown"
    try:
        st = os.lstat(sock_path)
    except OSError:
        return "unknown"
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != euid:
        return "unknown"

    allowed_peer_pids = set(tree_pids) if tree_pids else {broker_pid}
    deadline = time.monotonic() + max(0.05, float(timeout))
    system = platform.system()
    if system == "Linux":
        ss_bin = shutil.which("ss")
        if not ss_bin:
            return "unknown"
        reaper_ino = None
        if reaper_sock is not None:
            try:
                reaper_ino = os.fstat(reaper_sock.fileno()).st_ino
            except (OSError, ValueError):
                return "unknown"
        try:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return "unknown"
            listen_out = subprocess.check_output(
                [ss_bin, "-xp", "state", "listening"],
                stderr=subprocess.DEVNULL,
                timeout=rem,
            ).decode("utf-8", errors="surrogateescape")
            rem = deadline - time.monotonic()
            if rem <= 0:
                return "unknown"
            conn_out = subprocess.check_output(
                [ss_bin, "-xp", "state", "connected"],
                stderr=subprocess.DEVNULL,
                timeout=rem,
            ).decode("utf-8", errors="surrogateescape")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            return "unknown"
        listener_inodes = set()
        listener_recv_q = 0
        pid_extract_re = re.compile(r"\bpid=(\d+)(?:,|\))")
        esc_sock = re.escape(sock_path)
        listen_sock_re = re.compile(
            rf"^\S+\s+(?P<recv_q>\d+)\s+\d+\s+{esc_sock}\s+(?P<lino>\d+)\s+(?P<peer>\S+)\s+\d+(?:\s+(?P<proc>users:\(.*\)))?\s*$"
        )
        conn_local_re = re.compile(
            rf"^\S+\s+\S+\s+\d+\s+\d+\s+{esc_sock}\s+(?P<lino>\d+)\s+(?P<peer>\S+)\s+(?P<pino>\d+)(?:\s+(?P<proc>users:\(.*\)))?\s*$"
        )
        conn_peer_re = re.compile(
            rf"^\S+\s+\S+\s+\d+\s+\d+\s+(?P<laddr>.+?)\s+(?P<lino>\d+)\s+{esc_sock}\s+(?P<pino>\d+)(?:\s+(?P<proc>users:\(.*\)))?\s*$"
        )
        anon_row_re = re.compile(
            r"^u_(?:str|dgr|seq)\s+\S+\s+\d+\s+\d+\s+\*\s+(?P<lino>\d+)\s+\*\s+(?P<pino>\d+)(?:\s+(?P<proc>users:\(.*\)))?\s*$"
        )
        for line in listen_out.splitlines():
            if not line or line.startswith("Netid"):
                continue
            m = listen_sock_re.match(line)
            if not m:
                continue
            proc_col = m.group("proc") or ""
            holders = {int(x) for x in pid_extract_re.findall(proc_col)}
            # Reject listeners with missing holder info or any holder PID other than broker_pid.
            if holders == {broker_pid}:
                listener_inodes.add(int(m.group("lino")))
                rq = int(m.group("recv_q"))
                if rq > listener_recv_q:
                    listener_recv_q = rq
                if reaper_ino is None and rq > 0:
                    return "busy"
            else:
                return "busy"
        if not listener_inodes:
            return "unknown"
        if reaper_ino is not None and len(listener_inodes) > 1:
            return "busy"

        self_pid = os.getpid()
        reaper_accepted_inodes = set()
        reaper_client_peer_inos = set()
        retired_inos = set(retired_reaper_inos) if retired_reaper_inos else set()
        seen_retired_inos = set()
        anon_peers_by_ino = {}
        anon_holders_by_ino = {}
        for line in conn_out.splitlines():
            if not line or line.startswith("Netid"):
                continue
            am = anon_row_re.match(line)
            if am:
                alino = int(am.group("lino"))
                apino = int(am.group("pino"))
                aholders = {int(x) for x in pid_extract_re.findall(am.group("proc") or "")}
                anon_peers_by_ino[alino] = apino
                anon_holders_by_ino.setdefault(alino, set()).update(aholders)
            lm = conn_local_re.match(line)
            if lm:
                lino = int(lm.group("lino"))
                pino = int(lm.group("pino"))
                holders = {int(x) for x in pid_extract_re.findall(lm.group("proc") or "")}
                if (
                    reaper_ino is not None
                    and lm.group("peer") == "*"
                    and pino == reaper_ino
                    and holders == {broker_pid}
                ):
                    reaper_accepted_inodes.add(lino)
                    continue
                if (
                    reaper_ino is None
                    and lino in retired_inos
                    and lm.group("peer") == "*"
                    and pino == 0
                    and holders == {broker_pid}
                ):
                    seen_retired_inos.add(lino)
                    continue
                return "busy"
            pm = conn_peer_re.match(line)
            if pm:
                if reaper_ino is None:
                    return "busy"
                lino = int(pm.group("lino"))
                pino = int(pm.group("pino"))
                holders = {int(x) for x in pid_extract_re.findall(pm.group("proc") or "")}
                if lino == reaper_ino and holders == {self_pid}:
                    reaper_client_peer_inos.add(pino)
                    continue
                return "busy"

        if reaper_ino is not None:
            if len(reaper_accepted_inodes) > 1:
                return "busy"
            if len(reaper_accepted_inodes) != 1:
                # Require positive identification of the accepted reaper FD (never infer from backlog count).
                return "busy" if listener_recv_q > 1 else "unknown"
            acc_ino = next(iter(reaper_accepted_inodes))
            if listener_recv_q > 0:
                return "busy"
            client_ok = (
                (anon_peers_by_ino.get(reaper_ino) == acc_ino and anon_holders_by_ino.get(reaper_ino) == {self_pid})
                or (reaper_client_peer_inos == {acc_ino})
            )
            if not client_ok:
                return "unknown"
            if isinstance(out_reaper_broker_inos, set):
                out_reaper_broker_inos.add(acc_ino)

        return _verify_linux_broker_socket_fds(
            broker_pid,
            listener_inodes,
            conn_out,
            allowed_peer_pids,
            allowed_extra_broker_inodes=reaper_accepted_inodes | seen_retired_inos,
        )

    if system == "Darwin":
        lsof_bin = find_lsof()
        if not lsof_bin:
            return "unknown"
        reaper_fd_str = None
        if reaper_sock is not None:
            try:
                reaper_fd_str = str(reaper_sock.fileno())
            except (OSError, ValueError):
                return "unknown"
        try:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return "unknown"
            raw_out = subprocess.check_output(
                [lsof_bin, "-nP", "-U", "-F", "pfdn"],
                stderr=subprocess.DEVNULL,
                timeout=rem,
            ).decode("utf-8", errors="surrogateescape")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            return "unknown"

        self_pid = os.getpid()
        addr_to_pids = {}
        addr_to_pid_fds = {}
        broker_fds = []
        reaper_dev = None
        reaper_name = None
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
                    addr_to_pid_fds.setdefault(cur_dev, set()).add((cur_pid, cur_fd or ""))
            elif tag == "n" and cur_pid is not None:
                if reaper_fd_str is not None and cur_pid == self_pid and cur_fd == reaper_fd_str:
                    reaper_dev = cur_dev
                    reaper_name = val
                elif cur_pid == broker_pid:
                    broker_fds.append((cur_fd, cur_dev, val))
                elif sock_path in val:
                    external_path_holder = True

        if external_path_holder:
            return "busy"

        reaper_peer_addr = None
        reaper_cur_pcb = 0
        reaper_cur_peer_pcb = 0
        if reaper_fd_str is not None:
            if not reaper_dev or addr_to_pids.get(reaper_dev) != {self_pid}:
                return "unknown"
            if reaper_name and "->" in reaper_name:
                reaper_peer_addr = reaper_name.split("->", 1)[1].strip() or None
            r_kind, _, r_pcb, r_peer_pcb = _inspect_macos_unix_stream_fd(self_pid, int(reaper_fd_str))
            if r_kind != "connected" or r_pcb == 0 or r_peer_pcb == 0:
                return "unknown"
            if f"0x{r_pcb:x}" != reaper_dev.lower():
                return "unknown"
            reaper_cur_pcb = r_pcb
            reaper_cur_peer_pcb = r_peer_pcb

        # On macOS XNU, lsof -U reports accepted AF_UNIX server-side FDs with `n<sock_path>`
        # (same name as the listening socket) and `d<server_dev>` equal to the client's `n->0x<server_dev>`.
        # Separate the verified accepted reaper_sock FD by confirming mutual kernel PCB identity
        # against the live reaper_sock FD so FD reuse between lsof and proc_pidfdinfo cannot slip past.
        listener_entries = []
        matched_reaper_accepted = 0
        for fd_str, fd_dev, name in broker_fds:
            if name != sock_path:
                continue
            if (
                reaper_peer_addr is not None
                and fd_dev == reaper_peer_addr
                and fd_str
                and fd_str.isdigit()
            ):
                if addr_to_pids.get(fd_dev) != {broker_pid}:
                    return "busy"
                fd_kind, _, b_pcb, b_peer_pcb = _inspect_macos_unix_stream_fd(broker_pid, int(fd_str))
                if fd_kind == "listener":
                    return "busy"
                if (
                    fd_kind != "connected"
                    or b_pcb == 0
                    or b_pcb != reaper_cur_peer_pcb
                    or b_peer_pcb != reaper_cur_pcb
                    or f"0x{b_pcb:x}" != fd_dev.lower()
                ):
                    return "unknown"
                matched_reaper_accepted += 1
                if matched_reaper_accepted > 1:
                    return "busy"
                continue
            listener_entries.append((fd_str, fd_dev, name))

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

        app_server_cache = {}
        for fd_str, fd_dev, name in broker_fds:
            if name == sock_path:
                continue
            if "->" in name:
                peer_addr = name.split("->", 1)[1].strip()
                if reaper_dev is not None and peer_addr == reaper_dev:
                    if (
                        not fd_dev
                        or not fd_str
                        or not fd_str.isdigit()
                        or addr_to_pids.get(fd_dev) != {broker_pid}
                        or (reaper_peer_addr is not None and fd_dev != reaper_peer_addr)
                    ):
                        return "busy"
                    fd_kind, _, b_pcb, b_peer_pcb = _inspect_macos_unix_stream_fd(broker_pid, int(fd_str))
                    if fd_kind == "listener":
                        return "busy"
                    if (
                        fd_kind != "connected"
                        or b_pcb == 0
                        or b_pcb != reaper_cur_peer_pcb
                        or b_peer_pcb != reaper_cur_pcb
                        or f"0x{b_pcb:x}" != fd_dev.lower()
                    ):
                        return "unknown"
                    matched_reaper_accepted += 1
                    if matched_reaper_accepted > 1:
                        return "busy"
                    continue
                peer_pids = addr_to_pids.get(peer_addr, set())
                if not peer_pids or not peer_pids.issubset(allowed_peer_pids):
                    return "busy"
                # On macOS XNU, lsof prints '->0x<peer>' without a pathname for BOTH accepted
                # broker.sock connections AND internal stdio socketpairs. Require every co-holder
                # to be a non-broker tree member on stdio FDs (0, 1, 2) AND at least one holder
                # to be positively identified as `codex app-server` (allowing helpers that inherit
                # app-server stderr/stdout).
                peer_pid_fds = addr_to_pid_fds.get(peer_addr, set())
                if not peer_pid_fds:
                    return "unknown"
                has_app_server_holder = False
                for ppid, pfd in peer_pid_fds:
                    if ppid == broker_pid or pfd not in ("0", "1", "2"):
                        return "unknown"
                    if ppid not in app_server_cache:
                        app_server_cache[ppid] = _is_codex_app_server_pid(ppid)
                    if app_server_cache[ppid]:
                        has_app_server_holder = True
                if not has_app_server_holder:
                    return "unknown"
            elif sock_path in name:
                return "busy"

        if reaper_fd_str is None:
            if qinfo[0] > 0 or qinfo[1] > 0:
                return "busy"
        else:
            if matched_reaper_accepted != 1:
                # Require positive correlation of the accepted reaper FD; never infer from backlog count == 1.
                return "busy" if (qinfo[0] + qinfo[1]) > 1 else "unknown"
            if qinfo[0] > 0 or qinfo[1] > 0:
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


def _is_codex_executable(name: str) -> bool:
    return bool(name and _CODEX_EXE_RE.match(name))


def _codex_args_start_index(argv, exe_path=None):
    """Return index of first Codex CLI argument if argv/exe is a Codex CLI invocation, else None."""
    if not argv or is_broker_argv(argv):
        return None
    exe0 = os.path.basename(argv[0].replace("\\", "/"))
    exe_real = _exe_basename(exe_path or "")
    if _is_codex_executable(exe0) or _is_codex_executable(exe_real):
        return 1
    if (_is_node_executable(exe0) or _is_node_executable(exe_real)) and len(argv) >= 2:
        status, idx = _find_node_entry_index(argv)
        if status == "ok" and idx is not None:
            entry = argv[idx].replace("\\", "/")
            base = os.path.basename(entry).lower()
            if "/@openai/codex/" in entry or base in ("codex", "codex.js", "codex.mjs", "codex.cjs"):
                return idx + 1
    return None


def _classify_codex_argv(argv, exe_path=None) -> str:
    """Classify Codex CLI argv as 'none', 'protected', 'app_server_native', or 'app_server_node'."""
    if not argv or is_broker_argv(argv):
        return "none"
    exe0 = os.path.basename(argv[0].replace("\\", "/"))
    exe_real = _exe_basename(exe_path or "")
    if _CODEX_STANDALONE_EXE_RE.match(exe0) or _CODEX_STANDALONE_EXE_RE.match(exe_real):
        return "protected"
    start_idx = _codex_args_start_index(argv, exe_path=exe_path)
    if start_idx is None:
        return "none"
    is_native = _is_codex_executable(exe0) or _is_codex_executable(exe_real)
    i = start_idx
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            i += 1
            break
        if tok in _CODEX_VALUE_FLAGS:
            i += 2
            continue
        if tok in _CODEX_BOOL_FLAGS or (tok.startswith("-") and "=" in tok):
            i += 1
            continue
        if tok.startswith("-"):
            # Unknown global option before subcommand: fail closed as protected.
            return "protected"
        if tok != "app-server":
            return "protected"
        # Exempt ONLY the broker's stdio app-server (no trailing flags like `--listen ws://...`).
        trailing = argv[i + 1 :]
        if not trailing or trailing in (["--listen", "stdio://"], ["--listen=stdio://"]):
            return "app_server_native" if is_native else "app_server_node"
        return "protected"
    # No subcommand (or ended after '--') => interactive TUI or prompt invocation => protected.
    return "protected"


def is_protected_codex_argv(argv, exe_path=None) -> bool:
    """Return True if argv/exe is a standalone Codex invocation (exec, TUI, etc., not stdio app-server)."""
    return _classify_codex_argv(argv, exe_path=exe_path) == "protected"


def has_protected_codex_descendant(
    broker_pid: int,
    tree_pids,
    edges=None,
    allowed_app_server_pids=None,
    out_app_server_pids=None,
) -> tuple:
    """Return (blocked, reason) if any descendant is a protected Codex or non-broker-owned app-server."""
    app_servers = {}
    for pid in sorted(tree_pids):
        if pid == broker_pid:
            continue
        argv = get_process_argv(pid)
        exe_path = get_process_exe_path(pid)
        if argv is None or not exe_path:
            if not is_pid_live(pid) or is_zombie(pid):
                continue
            return (True, f"uninspectable_descendant:{pid}")
        kind = _classify_codex_argv(argv, exe_path=exe_path)
        if kind == "protected":
            return (True, f"protected_codex_descendant:{pid}")
        if kind in ("app_server_native", "app_server_node"):
            app_servers[pid] = kind

    if not app_servers:
        return (False, "none")

    if allowed_app_server_pids is not None:
        for pid in sorted(app_servers):
            if pid not in allowed_app_server_pids:
                return (True, f"protected_codex_descendant:{pid}")
        if out_app_server_pids is not None:
            out_app_server_pids.update(app_servers.keys())
        return (False, "none")

    if edges is None:
        edges, incomplete = list_all_process_edges()
        if incomplete:
            return (True, "incomplete_proc_for_codex_check")
    ppid_by_pid = {pid: ppid for pid, ppid, _ in edges}

    # Exempt ONLY the broker's single direct backend chain:
    #   broker -> codex app-server (native)
    #   broker -> node .../codex.js app-server [-> codex app-server (native)]
    direct = [pid for pid in sorted(app_servers) if ppid_by_pid.get(pid) == broker_pid]
    if len(direct) != 1:
        extra = [pid for pid in sorted(app_servers) if pid not in direct]
        bad_pid = direct[1] if len(direct) > 1 else (extra[0] if extra else sorted(app_servers)[0])
        return (True, f"protected_codex_descendant:{bad_pid}")

    root_srv = direct[0]
    exempt = {root_srv}
    if app_servers[root_srv] == "app_server_node":
        native_children = [
            pid
            for pid in sorted(app_servers)
            if pid != root_srv
            and app_servers[pid] == "app_server_native"
            and ppid_by_pid.get(pid) == root_srv
        ]
        if len(native_children) == 1:
            exempt.add(native_children[0])
    extra = [pid for pid in sorted(app_servers) if pid not in exempt]
    if extra:
        return (True, f"protected_codex_descendant:{extra[0]}")

    if out_app_server_pids is not None:
        out_app_server_pids.update(exempt)
    return (False, "none")


def classify_member_state(pid: int, expected_start_key, euid: int) -> str:
    """Return 'gone', 'alive_same', 'reused', 'foreign', or 'unknown' for a tracked PID."""
    info = get_proc_info(pid)
    if not info:
        if not is_pid_live(pid):
            return "gone"
        if is_zombie(pid):
            return "gone"
        return "unknown"
    if info[2] != expected_start_key:
        return "reused"
    if info[0] != euid:
        return "foreign"
    if is_zombie(pid):
        return "gone"
    return "alive_same"


def is_original_process_dead(state: str) -> bool:
    """Return True only when there is positive proof the original process has exited or been reused.

    Ownership changes ('foreign') and inspection failures ('unknown') are never treated as exit.
    """
    return state in ("gone", "reused")


def _reject_json_constant(val: str):
    raise ValueError(f"Non-standard JSON constant: {val}")


def _strict_json_loads(text: str):
    """Parse RFC 8259 JSON strictly (rejecting NaN, Infinity, -Infinity to match JS JSON.parse)."""
    return json.loads(text, parse_constant=_reject_json_constant)


def _inspect_regular_json_bytes_from_fd(
    fd: int, euid: int, max_bytes: int = MAX_BROKER_JSON_BYTES, allow_foreign_uid: bool = False
):
    """Inspect fd once as a regular JSON object, returning raw bytes alongside parsed data.

    Returns (status, data, stat_result, raw_bytes) where status is 'ok', 'non_regular', 'invalid_json', or 'read_error'.
    """
    try:
        st = os.fstat(fd)
    except OSError:
        return ("read_error", None, None, None)
    if not stat.S_ISREG(st.st_mode) or (not allow_foreign_uid and st.st_uid != euid):
        return ("non_regular", None, st, None)
    if st.st_size > max_bytes:
        return ("invalid_json", None, st, None)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        chunks = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        return ("read_error", None, st, None)
    if total > max_bytes:
        return ("invalid_json", None, st, None)
    raw_bytes = b"".join(chunks)
    if len(raw_bytes) != st.st_size:
        return ("read_error", None, st, None)
    try:
        data = _strict_json_loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return ("invalid_json", None, st, raw_bytes)
    if not isinstance(data, dict):
        return ("invalid_json", None, st, raw_bytes)
    return ("ok", data, st, raw_bytes)


def _inspect_regular_json_from_fd(
    fd: int, euid: int, max_bytes: int = MAX_BROKER_JSON_BYTES, allow_foreign_uid: bool = False
):
    """Inspect fd as a regular JSON object (owned by euid unless allow_foreign_uid=True).

    Returns (status, data, stat_result) where status is 'ok', 'non_regular', 'invalid_json', or 'read_error'.
    """
    status, data, st, _ = _inspect_regular_json_bytes_from_fd(
        fd, euid, max_bytes=max_bytes, allow_foreign_uid=allow_foreign_uid
    )
    return (status, data, st)


def _inspect_regular_json_nofollow(
    path: str, euid: int, max_bytes: int = MAX_BROKER_JSON_BYTES, allow_foreign_uid: bool = False
):
    """Open path with O_NOFOLLOW|O_NONBLOCK and inspect JSON.

    Returns (status, data, stat_result) where status is 'ok', 'missing', 'non_regular',
    'invalid_json', or 'read_error'.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", None, None)
    except OSError as exc:
        if getattr(exc, "errno", None) in (getattr(os, "ELOOP", 40), 40, 62):
            return ("non_regular", None, None)
        return ("read_error", None, None)
    try:
        return _inspect_regular_json_from_fd(
            fd, euid, max_bytes=max_bytes, allow_foreign_uid=allow_foreign_uid
        )
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _broker_json_matches(data: dict, broker_pid: int, expected_endpoint: str) -> bool:
    if not isinstance(data, dict):
        return False
    rec_ep = data.get("endpoint")
    return _json_num_equals_pid(data.get("pid"), broker_pid) and rec_ep == expected_endpoint


def resolve_node_posix_tmpdir(env: dict):
    """Mirror Node.js POSIX os.tmpdir() precedence: TMPDIR || TMP || TEMP || /tmp.

    Returns (path, is_valid_abs). Rejects relative env values rather than resolving against reaper cwd.
    """
    for key in ("TMPDIR", "TMP", "TEMP"):
        val = env.get(key)
        if val:
            if not os.path.isabs(val):
                return (val, False)
            return (val.rstrip("/") or "/", True)
    return ("/tmp", True)


def resolve_plugin_state_dir(cwd: str, state_root: str):
    """Mirror openai/codex-plugin-cc state.mjs resolveStateDir(cwd) for a given state_root."""
    if not cwd or not state_root:
        return None
    workspace_root = cwd
    if os.path.isdir(cwd):
        try:
            top = subprocess.check_output(
                ["git", "-C", cwd, "rev-parse", "--show-toplevel"],
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            ).decode("utf-8", errors="surrogateescape").strip()
            if top:
                workspace_root = top
        except (OSError, subprocess.SubprocessError):
            workspace_root = cwd
    try:
        canonical = os.path.realpath(workspace_root)
    except OSError:
        canonical = workspace_root
    slug_src = os.path.basename(workspace_root.rstrip("/\\")) or "workspace"
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", slug_src).strip("-") or "workspace"
    try:
        canonical_bytes = canonical.encode("utf-8")
    except UnicodeEncodeError:
        return None
    digest = hashlib.sha256(canonical_bytes).hexdigest()[:16]
    return os.path.join(state_root, f"{slug}-{digest}")


def _verify_linux_same_fs_view(broker_pid: int) -> tuple:
    """Verify broker shares the reaper's mount namespace and root directory on Linux."""
    if platform.system() != "Linux":
        return (True, "ok")
    try:
        self_mnt = os.readlink("/proc/self/ns/mnt")
        proc_mnt = os.readlink(f"/proc/{broker_pid}/ns/mnt")
        if self_mnt != proc_mnt:
            return (False, "different_mount_namespace")
        self_root = os.stat("/proc/self/root")
        proc_root = os.stat(f"/proc/{broker_pid}/root")
        if (self_root.st_dev, self_root.st_ino) != (proc_root.st_dev, proc_root.st_ino):
            return (False, "different_root_filesystem")
        return (True, "ok")
    except OSError as exc:
        return (False, f"unverifiable_fs_view:{exc}")


def _read_raw_fd_bytes(fd: int, limit: int = MAX_BROKER_JSON_BYTES):
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        chunks = []
        total = 0
        while total <= limit:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            return None
        return b"".join(chunks)
    except OSError:
        return None


def _is_verified_torn_transition(cur_bytes: bytes, orig_bytes: bytes, intended_bytes: bytes) -> bool:
    """Return True iff cur_bytes is a valid crash/torn state between orig_bytes and intended_bytes.

    Accepts both prefix short-writes and out-of-order 512-byte/4096-byte storage block flushes:
    every 512-byte sector must equal orig, intended, or a prefix of intended + tail of orig,
    and at least one differing byte must reflect intended_bytes.
    """
    n = len(orig_bytes)
    if n == 0 or len(intended_bytes) != n or len(cur_bytes) != n:
        return False
    if cur_bytes == intended_bytes:
        return True
    if cur_bytes == orig_bytes:
        return False
    sector = 512
    saw_intended_diff = False
    for off in range(0, n, sector):
        end = min(n, off + sector)
        c_blk = cur_bytes[off:end]
        o_blk = orig_bytes[off:end]
        i_blk = intended_bytes[off:end]
        if c_blk == o_blk:
            continue
        if c_blk == i_blk:
            if i_blk != o_blk:
                saw_intended_diff = True
            continue
        # Allow a single short-write prefix/suffix split within this sector.
        split = 0
        blk_len = end - off
        while split < blk_len and c_blk[split] == i_blk[split]:
            split += 1
        if split == 0 or c_blk[split:] != o_blk[split:]:
            return False
        if c_blk[:split] != o_blk[:split]:
            saw_intended_diff = True
    return saw_intended_diff


def _pending_retry_inodes_for_broker(broker_pid: int, b_sk, endpoint: str, euid: int) -> set:
    """Return set of (dev, ino) backed by a current-context pending journal entry for this broker."""
    ctx = get_process_namespace_context()
    sk_norm = _deserialize_start_key(_serialize_start_key(b_sk))
    allowed = set()
    try:
        with _locked_pending_journal():
            ok, items, _ = _load_pending_retirements_unlocked(euid)
            if not ok:
                return set()
            for e in items:
                if not isinstance(e, dict) or e.get("context") != ctx:
                    continue
                key = _pending_entry_key(e)
                if key is None:
                    continue
                e_pid, e_sk, e_ep, _, e_dev, e_ino, _ = key
                if e_pid == broker_pid and e_sk == sk_norm and e_ep == endpoint:
                    allowed.add((e_dev, e_ino))
    except OSError:
        return set()
    return allowed


def _secondary_state_roots() -> list:
    roots = []
    env_plugin_data = os.environ.get("CLAUDE_PLUGIN_DATA")
    if env_plugin_data and os.path.isabs(env_plugin_data):
        roots.append(os.path.join(env_plugin_data, "state"))
    roots.append(os.path.expanduser("~/.claude/plugins/data/codex-openai-codex/state"))
    roots.append(os.path.join(tempfile.gettempdir(), "codex-companion"))
    roots.append("/tmp/codex-companion")
    return roots


def discover_and_pin_broker_json(
    broker_pid: int, expected_endpoint: str, broker_argv: list, euid: int, b_sk=None
) -> tuple:
    """Discover matching broker.json files and pin open O_RDWR fds before shutdown.

    Returns (ok, pinned_records, error_reason) where pinned_records is
    [(path, fd, st_dev, st_ino, phase2_obj, orig_bytes, phase1_bytes, phase2_bytes)].
    Requires exact numeric pid on fresh discovery; accepts explicit pid: null only for a retry
    backed by a matching current-context pending journal entry.
    """
    if not expected_endpoint:
        return (False, [], "missing_endpoint")
    fs_ok, fs_reason = _verify_linux_same_fs_view(broker_pid)
    if not fs_ok:
        return (False, [], fs_reason)
    proc_env = get_process_env(broker_pid)
    if proc_env is None:
        return (False, [], "unreadable_broker_env")

    retry_inodes = _pending_retry_inodes_for_broker(broker_pid, b_sk, expected_endpoint, euid) if b_sk is not None else set()

    plugin_data = proc_env.get("CLAUDE_PLUGIN_DATA")
    if plugin_data:
        if not os.path.isabs(plugin_data):
            return (False, [], f"relative_state_root:{plugin_data}")
        primary_root = os.path.join(plugin_data, "state")
    else:
        tmpdir_val, tmpdir_abs = resolve_node_posix_tmpdir(proc_env)
        if not tmpdir_abs:
            return (False, [], f"relative_tmpdir:{tmpdir_val}")
        primary_root = os.path.join(tmpdir_val, "codex-companion")

    raw_roots = [primary_root] + _secondary_state_roots()

    seen_roots = set()
    candidate_files = []  # [(path, is_primary)]
    seen_files = set()
    cwd_arg = extract_argv_flag(broker_argv or [], "--cwd")

    for idx, root in enumerate(raw_roots):
        if not root:
            continue
        is_primary = idx == 0
        try:
            os.lstat(root)
        except FileNotFoundError as exc:
            if is_primary:
                return (False, [], f"missing_primary_state_root:{root}:{exc}")
            continue
        except OSError as exc:
            return (False, [], f"inaccessible_state_root:{root}:{exc}")
        try:
            real_root = os.path.realpath(root)
            st_real = os.stat(real_root)
        except OSError as exc:
            return (False, [], f"inaccessible_state_root:{root}:{exc}")
        if not stat.S_ISDIR(st_real.st_mode):
            return (False, [], f"non_dir_state_root:{root}")
        if real_root in seen_roots:
            continue
        seen_roots.add(real_root)

        try:
            with os.scandir(root) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            return (False, [], f"symlink_state_entry:{entry.path}")
                        st_dir = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        return (False, [], f"unreadable_state_entry:{entry.path}:{exc}")
                    if not stat.S_ISDIR(st_dir.st_mode):
                        continue
                    bj = os.path.join(entry.path, "broker.json")
                    if bj not in seen_files:
                        seen_files.add(bj)
                        candidate_files.append((bj, is_primary))
        except FileNotFoundError:
            if is_primary:
                return (False, [], f"unreadable_state_root:{real_root}:missing")
            continue
        except PermissionError as exc:
            # Skip a foreign-owned secondary fallback root (e.g. another user's /tmp/codex-companion)
            # ONLY after the kernel itself denies scandir AND confirms the invoking account cannot
            # traverse it (respecting POSIX mode bits as well as macOS/Linux extended ACLs).
            if not is_primary and st_real.st_uid != euid and not os.access(real_root, os.X_OK):
                continue
            return (False, [], f"unreadable_state_root:{real_root}:{exc}")
        except OSError as exc:
            return (False, [], f"unreadable_state_root:{real_root}:{exc}")

        if cwd_arg:
            direct_dir = resolve_plugin_state_dir(cwd_arg, root)
            if direct_dir:
                try:
                    st_dd = os.lstat(direct_dir)
                    if stat.S_ISDIR(st_dd.st_mode):
                        direct_file = os.path.join(direct_dir, "broker.json")
                        if direct_file not in seen_files:
                            seen_files.add(direct_file)
                            candidate_files.append((direct_file, is_primary))
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    return (False, [], f"unreadable_state_entry:{direct_dir}:{exc}")

    pinned = []
    primary_pinned_count = 0
    seen_inodes = set()
    rdwr_flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        for path, is_primary in candidate_files:
            # In secondary fallback roots (e.g. shared /tmp/codex-companion on multi-user hosts),
            # inspect readable foreign-owned regular JSON read-only to rule out unrelated records;
            # any matching, conflicting, or unreadable foreign record still fails closed.
            status, data, st = _inspect_regular_json_nofollow(
                path, euid, allow_foreign_uid=(not is_primary)
            )
            if status == "missing":
                continue
            if status != "ok":
                close_pinned_broker_json(pinned)
                return (False, [], f"unpinnable_broker_json:{path}:{status}")
            key = (st.st_dev, st.st_ino)
            allow_null = key in retry_inodes
            if _json_num_equals_pid(data.get("pid"), broker_pid) and data.get("endpoint") != expected_endpoint:
                close_pinned_broker_json(pinned)
                return (False, [], f"conflicting_pid_record:{path}")
            if not _broker_json_matches_phase(data, broker_pid, expected_endpoint, allow_pid_null=allow_null):
                continue
            if st.st_uid != euid:
                close_pinned_broker_json(pinned)
                return (False, [], f"foreign_matching_broker_json:{path}:uid={st.st_uid}")
            if key in seen_inodes:
                if is_primary:
                    primary_pinned_count += 1
                continue
            try:
                fd = os.open(path, rdwr_flags)
            except OSError as exc:
                close_pinned_broker_json(pinned)
                return (False, [], f"unwritable_broker_json:{path}:{exc}")
            p_status, p_data, p_st, orig_bytes = _inspect_regular_json_bytes_from_fd(fd, euid)
            if p_status != "ok" or p_data is None or p_st is None or orig_bytes is None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                close_pinned_broker_json(pinned)
                return (False, [], f"unreadable_pinned_broker_json:{path}:{p_status}")
            if p_st.st_nlink > 1:
                try:
                    os.close(fd)
                except OSError:
                    pass
                close_pinned_broker_json(pinned)
                return (False, [], f"hardlinked_broker_json:{path}")
            if p_st.st_mode & 0o022:
                try:
                    os.close(fd)
                except OSError:
                    pass
                close_pinned_broker_json(pinned)
                return (False, [], f"group_or_world_writable_broker_json:{path}")
            try:
                _verify_fd_no_macos_acl(fd, path)
            except OSError as exc:
                try:
                    os.close(fd)
                except OSError:
                    pass
                close_pinned_broker_json(pinned)
                return (False, [], f"acl_unsafe_broker_json:{path}:{exc}")
            dir_ok, dir_reason = _verify_non_replaceable_dir_chain(os.path.dirname(path), euid)
            if not dir_ok:
                try:
                    os.close(fd)
                except OSError:
                    pass
                close_pinned_broker_json(pinned)
                return (False, [], f"replaceable_broker_json_dir:{path}:{dir_reason}")
            p_key = (p_st.st_dev, p_st.st_ino)
            if _json_num_equals_pid(p_data.get("pid"), broker_pid) and p_data.get("endpoint") != expected_endpoint:
                try:
                    os.close(fd)
                except OSError:
                    pass
                close_pinned_broker_json(pinned)
                return (False, [], f"conflicting_pid_record:{path}")
            if not _broker_json_matches_phase(p_data, broker_pid, expected_endpoint, allow_pid_null=(p_key in retry_inodes)):
                try:
                    os.close(fd)
                except OSError:
                    pass
                continue
            phase2_obj = _build_retired_broker_json_obj(p_data)
            phase1_obj = _build_retired_broker_json_obj(p_data, keep_endpoint=expected_endpoint)
            phase1_bytes = _encode_fitted_broker_json(phase1_obj, len(orig_bytes))
            phase2_bytes = _encode_fitted_broker_json(phase2_obj, len(orig_bytes))
            if phase1_bytes is None or phase2_bytes is None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                close_pinned_broker_json(pinned)
                return (False, [], f"retire_payload_too_large:{path}")
            seen_inodes.add(p_key)
            if is_primary:
                primary_pinned_count += 1
            pinned.append((path, fd, p_st.st_dev, p_st.st_ino, phase2_obj, orig_bytes, phase1_bytes, phase2_bytes))
        if primary_pinned_count == 0:
            close_pinned_broker_json(pinned)
            return (False, [], "no_matching_primary_broker_json")
        return (True, pinned, "ok")
    except Exception:
        close_pinned_broker_json(pinned)
        raise


def close_pinned_broker_json(pinned) -> None:
    if not pinned:
        return
    for item in pinned:
        fd = item[1]
        try:
            os.close(fd)
        except OSError:
            pass
    pinned.clear()


def _build_retired_broker_json_obj(data: dict, keep_endpoint=None) -> dict:
    """Build neutralized broker.json dict for Phase 1 (keep_endpoint set) or final Phase 2.

    Phase 1 (before RPC) neutralizes pid -> null while preserving endpoint and session cleanup
    paths (logFile, pidFile, sessionDir) so an interrupted shutdown remains recoverable.
    Phase 2 (final record after broker exit and socket cleanup/replacement) clears endpoint AND
    omits pathname-based deletion fields (logFile, pidFile, sessionDir) so a later teardown can
    never unlink a replacement broker's files by pathname.
    """
    retired = {}
    if isinstance(keep_endpoint, str):
        for keep_key in ("logFile", "pidFile", "sessionDir"):
            if keep_key in data and (data[keep_key] is None or isinstance(data[keep_key], str)):
                retired[keep_key] = data[keep_key]
        retired["pid"] = None
        retired["endpoint"] = keep_endpoint
    else:
        retired["pid"] = None
        retired["endpoint"] = None
    retired["retiredBy"] = "codex-broker-reaper"
    return retired


def _encode_retired_broker_json(retired_obj: dict, target_len: int = 0):
    """Encode compact UTF-8 JSON (matching Node JSON.stringify), padded to target_len when shorter.

    Falls back to ensure_ascii=True if strings contain lone surrogates. Returns bytes if it fits
    within both MAX_BROKER_JSON_BYTES and target_len (when target_len > 0), else None.
    """
    try:
        body = json.dumps(retired_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        body = json.dumps(retired_obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(body) + 1 > MAX_BROKER_JSON_BYTES:
        return None
    if target_len > 0:
        if len(body) + 1 > target_len:
            return None
        pad = target_len - len(body) - 1
        return body + (b" " * pad) + b"\n"
    return body + b"\n"


def _encode_fitted_broker_json(retired_obj: dict, target_len: int):
    """Encode retired_obj to fit target_len, falling back to omitting optional retiredBy."""
    payload = _encode_retired_broker_json(retired_obj, target_len=target_len)
    if payload is None and "retiredBy" in retired_obj:
        compact_obj = {k: v for k, v in retired_obj.items() if k != "retiredBy"}
        payload = _encode_retired_broker_json(compact_obj, target_len=target_len)
    return payload


def _broker_json_matches_phase(data: dict, broker_pid: int, expected_endpoint: str, allow_pid_null: bool = False) -> bool:
    if not isinstance(data, dict):
        return False
    if data.get("endpoint") != expected_endpoint:
        return False
    if "pid" not in data:
        return False
    rec_pid = data["pid"]
    if _json_num_equals_pid(rec_pid, broker_pid):
        return True
    if allow_pid_null and rec_pid is None:
        return True
    return False


def retire_pinned_broker_json_fd(
    fd: int,
    orig_dev: int,
    orig_ino: int,
    broker_pid: int,
    expected_endpoint: str,
    euid: int,
    recovery_obj=None,
    clear_endpoint: bool = True,
    torn_transitions=None,
    expected_source_bytes=None,
) -> str:
    """Best-effort neutralize a pinned broker.json inode while zero Claude Code sessions are active.

    Phase 1 (clear_endpoint=False, before RPC): neutralizes pid -> null while preserving endpoint
    and cleanup paths so no stale PID can ever survive interruption.
    Phase 2 (clear_endpoint=True, after broker exit): neutralizes endpoint -> null as well.
    When expected_source_bytes is supplied (bytes or tuple/list of allowed exact source bytes from
    the journal), verifies the current file bytes match before writing so post-discovery mutations
    (e.g. changed logFile) never drift from the journaled recovery transition.
    """
    if fcntl is None or not hasattr(fcntl, "flock"):
        return "retire_lock_unavailable"
    locked = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError:
            return "retire_lock_busy"

        # Verify zero live Claude Code sessions BEFORE inspecting the record so no full
        # process-table scan occurs between record validation and pwrite().
        try:
            edges, incomplete = list_all_process_edges()
        except RuntimeError:
            return "deferred_live_claude"
        if incomplete:
            return "deferred_live_claude"
        claude_blocked, _ = has_live_claude_session(euid, edges)
        if claude_blocked:
            return "deferred_live_claude"

        try:
            st = os.fstat(fd)
        except OSError:
            return "retire_read_failed"
        if not stat.S_ISREG(st.st_mode) or st.st_uid != euid:
            return "retire_invalid_record"
        if st.st_nlink > 1:
            return "retire_hardlinked_record"
        if st.st_mode & 0o022:
            return "retire_writable_by_others"
        try:
            _verify_fd_no_macos_acl(fd, "broker.json")
        except OSError:
            return "retire_acl_unsafe"
        if (st.st_dev, st.st_ino) != (orig_dev, orig_ino):
            return "replaced_skipped"

        cur_bytes = _read_raw_fd_bytes(fd)
        if cur_bytes is None:
            return "retire_read_failed"
        if len(cur_bytes) != st.st_size:
            return "retire_read_failed"

        # Check recorded byte transitions FIRST before parsing JSON so a torn write that happens
        # to remain syntactically valid JSON is never misclassified as 'replaced_skipped'.
        payload = None
        intermediate_payload = None
        if torn_transitions and isinstance(recovery_obj, dict):
            for ob, ib in torn_transitions:
                if (
                    isinstance(ob, bytes)
                    and isinstance(ib, bytes)
                    and cur_bytes != ob
                    and cur_bytes != ib
                    and _is_verified_torn_transition(cur_bytes, ob, ib)
                ):
                    if not clear_endpoint:
                        # Write the journaled Phase-1 image verbatim so logFile/pidFile/sessionDir
                        # and exact padded bytes are preserved for subsequent --apply / Phase-2 runs.
                        payload = ib
                    else:
                        payload = _encode_fitted_broker_json(recovery_obj, target_len=len(cur_bytes))
                        if payload is None:
                            return "retire_payload_too_large"
                        # Complete and fsync the interrupted transition's target image first so we
                        # never create an unrecoverable 3-way partial split across two phases.
                        if ib != payload:
                            intermediate_payload = ib
                    break

        if payload is None:
            valid_sources = None
            if expected_source_bytes is not None:
                allowed_sources = (
                    expected_source_bytes
                    if isinstance(expected_source_bytes, (tuple, list))
                    else (expected_source_bytes,)
                )
                valid_sources = [s for s in allowed_sources if isinstance(s, bytes)]

            # Recognize an already-written (possibly un-fsynced) exact Phase-2 image on the pinned
            # inode and force durable barrier before returning 'retired' so cache-only bytes are never lost.
            if clear_endpoint and isinstance(recovery_obj, dict):
                expected_p2 = _encode_fitted_broker_json(recovery_obj, target_len=len(cur_bytes))
                if (
                    expected_p2 is not None
                    and cur_bytes == expected_p2
                    and (valid_sources is None or cur_bytes in valid_sources)
                ):
                    try:
                        _durable_fsync(fd)
                        return "retired"
                    except OSError:
                        return "retire_write_failed"

            try:
                data = _strict_json_loads(cur_bytes.decode("utf-8"))
            except (ValueError, UnicodeDecodeError, RecursionError):
                return "retire_invalid_record"
            if not isinstance(data, dict):
                return "retire_invalid_record"
            if not _broker_json_matches_phase(data, broker_pid, expected_endpoint, allow_pid_null=True):
                return "replaced_skipped"
            if expected_source_bytes is not None:
                if not valid_sources or cur_bytes not in valid_sources:
                    return "retire_source_bytes_changed"
            if clear_endpoint:
                out_obj = recovery_obj if isinstance(recovery_obj, dict) else _build_retired_broker_json_obj(data)
            else:
                out_obj = _build_retired_broker_json_obj(data, keep_endpoint=expected_endpoint)
            payload = _encode_fitted_broker_json(out_obj, target_len=len(cur_bytes))
            if payload is None:
                return "retire_payload_too_large"

        def _pwrite_and_fsync(buf: bytes) -> bool:
            view = memoryview(buf)
            written = 0
            while written < len(view):
                if hasattr(os, "pwrite"):
                    n = os.pwrite(fd, view[written:], written)
                else:
                    os.lseek(fd, written, os.SEEK_SET)
                    n = os.write(fd, view[written:])
                if n <= 0:
                    return False
                written += n
            _durable_fsync(fd)
            return True

        try:
            if intermediate_payload is not None and not _pwrite_and_fsync(intermediate_payload):
                return "retire_write_failed"
            if not _pwrite_and_fsync(payload):
                return "retire_write_failed"
            return "retired"
        except OSError:
            return "retire_write_failed"
    finally:
        if locked and fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass


def get_process_namespace_context() -> dict:
    """Return machine + boot + PID/mount-namespace + rootfs identity (independent of mutable hostname)."""
    system = platform.system()
    pid_ns = None
    mnt_ns = None
    time_ns = None
    boot_id = None
    machine_id = None
    root_dev_ino = None
    if system == "Linux":
        try:
            pid_ns = os.readlink("/proc/self/ns/pid")
        except OSError:
            pid_ns = "unreadable"
        try:
            mnt_ns = os.readlink("/proc/self/ns/mnt")
        except OSError:
            mnt_ns = "unreadable"
        try:
            time_ns = os.readlink("/proc/self/ns/time")
        except FileNotFoundError:
            time_ns = "unsupported"
        except OSError:
            time_ns = "unreadable"
        try:
            with open("/proc/sys/kernel/random/boot_id", "r", encoding="utf-8") as f:
                boot_id = f.read().strip() or "unreadable"
        except OSError:
            boot_id = "unreadable"
        for mid_path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                with open(mid_path, "r", encoding="utf-8") as f:
                    val = f.read().strip()
                if val:
                    machine_id = val
                    break
            except OSError:
                continue
    elif system == "Darwin":
        boot_id = get_macos_boot_session_uuid() or "unreadable"
        machine_id = get_macos_machine_uuid()
    try:
        st_root = os.stat("/")
        root_dev_ino = [st_root.st_dev, st_root.st_ino]
    except OSError:
        root_dev_ino = None
    return {
        "system": system,
        "machine_id": machine_id,
        "boot_id": boot_id,
        "pid_ns": pid_ns,
        "mnt_ns": mnt_ns,
        "time_ns": time_ns,
        "root_dev_ino": root_dev_ino,
    }


def _is_same_host_prior_boot(entry_ctx, cur_ctx) -> bool:
    """Return True if entry_ctx is from the same stable machine_id but a different boot_id."""
    if not isinstance(entry_ctx, dict) or not isinstance(cur_ctx, dict):
        return False
    if entry_ctx == cur_ctx:
        return False
    e_mid = entry_ctx.get("machine_id")
    c_mid = cur_ctx.get("machine_id")
    return (
        entry_ctx.get("system") == cur_ctx.get("system")
        and isinstance(e_mid, str)
        and bool(e_mid)
        and e_mid == c_mid
        and isinstance(entry_ctx.get("boot_id"), str)
        and bool(entry_ctx.get("boot_id"))
        and entry_ctx.get("boot_id") != "unreadable"
        and isinstance(cur_ctx.get("boot_id"), str)
        and bool(cur_ctx.get("boot_id"))
        and cur_ctx.get("boot_id") != "unreadable"
        and entry_ctx.get("boot_id") != cur_ctx.get("boot_id")
    )


def _is_same_host_same_boot_other_ns(entry_ctx, cur_ctx) -> bool:
    """Return True if entry_ctx is from the same machine_id and boot_id but a different namespace/rootfs."""
    if not isinstance(entry_ctx, dict) or not isinstance(cur_ctx, dict):
        return False
    if entry_ctx == cur_ctx:
        return False
    e_mid = entry_ctx.get("machine_id")
    c_mid = cur_ctx.get("machine_id")
    e_boot = entry_ctx.get("boot_id")
    c_boot = cur_ctx.get("boot_id")
    return (
        entry_ctx.get("system") == cur_ctx.get("system")
        and isinstance(e_mid, str)
        and bool(e_mid)
        and e_mid == c_mid
        and isinstance(e_boot, str)
        and bool(e_boot)
        and e_boot != "unreadable"
        and e_boot == c_boot
    )


def _account_state_dir() -> str:
    """Derive a stable per-UID state directory from passwd, independent of HOME and XDG_STATE_HOME."""
    if os.name == "posix":
        if pwd is None or not hasattr(os, "geteuid"):
            raise RuntimeError("POSIX pwd module is required to derive a trusted per-UID state directory.")
        try:
            pw_dir = pwd.getpwuid(os.geteuid()).pw_dir
        except (KeyError, OSError) as exc:
            raise RuntimeError(
                "Cannot resolve per-UID home directory from passwd; refusing to fall back to mutable HOME."
            ) from exc
        if not pw_dir or not os.path.isabs(pw_dir):
            raise RuntimeError(f"Trusted passwd home directory is not absolute: {pw_dir!r}")
        return os.path.join(pw_dir, ".local", "state", "codex-broker-reaper")
    raise RuntimeError("Per-UID POSIX state directory is unsupported on this platform.")


def _pending_retirements_path() -> str:
    return os.path.join(_account_state_dir(), "pending-retirements.json")


def _pending_lock_path() -> str:
    return f"{_pending_retirements_path()}.lock"


def _durable_fsync(fd: int) -> None:
    """Power-loss durability barrier: F_FULLFSYNC on macOS (fail-closed), os.fsync elsewhere."""
    if platform.system() == "Darwin":
        if fcntl is None or not hasattr(fcntl, "fcntl"):
            raise OSError("macOS F_FULLFSYNC requires fcntl.fcntl")
        fcntl.fcntl(fd, getattr(fcntl, "F_FULLFSYNC", MACOS_F_FULLFSYNC))
        return
    os.fsync(fd)


def _fsync_dir(dir_path: str) -> None:
    """Durably sync dir_path metadata to disk on POSIX; raises OSError on failure."""
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    dfd = os.open(dir_path, flags)
    try:
        _durable_fsync(dfd)
    finally:
        try:
            os.close(dfd)
        except OSError:
            pass


def _verify_dir_fd_non_replaceable(fd: int, euid: int, label: str, allow_root_sticky: bool = True) -> None:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Path component is not a directory: {label}")
    if st.st_uid not in (euid, 0):
        raise OSError(f"Directory owned by untrusted uid {st.st_uid}: {label}")
    if (st.st_mode & 0o022) and not (allow_root_sticky and st.st_uid == 0 and bool(st.st_mode & stat.S_ISVTX)):
        raise OSError(f"Directory is group/world-writable (mode {oct(st.st_mode & 0o777)}): {label}")
    _verify_fd_no_macos_acl(fd, label)


def _open_verified_dir_step(
    parent_fd: int,
    comp: str,
    euid: int,
    label: str,
    allow_root_sticky: bool = True,
    _depth_limit: int = 16,
    allow_search_only: bool = False,
) -> int:
    """Open child directory component with O_NOFOLLOW|O_DIRECTORY, permitting only root-owned OS symlinks.

    When allow_search_only=True on Linux, falls back to O_PATH|O_DIRECTORY|O_NOFOLLOW on EACCES
    so trusted search-only (0711) intermediate ancestors like /home remain traversable.
    """
    if _depth_limit <= 0:
        raise OSError(f"Symlink depth limit exceeded: {label}")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    o_path = getattr(os, "O_PATH", 0)
    try:
        cfd = os.open(comp, dir_flags, dir_fd=parent_fd)
    except PermissionError:
        if allow_search_only and platform.system() == "Linux" and o_path:
            cfd = os.open(
                comp,
                o_path | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=parent_fd,
            )
        else:
            raise
    except OSError as exc:
        # Linux returns ENOTDIR (and macOS/BSD return ELOOP) when O_DIRECTORY|O_NOFOLLOW hits a symlink.
        if getattr(exc, "errno", None) in (errno.ELOOP, errno.ENOTDIR, getattr(os, "ELOOP", 40)):
            lst = os.lstat(comp, dir_fd=parent_fd)
            if stat.S_ISLNK(lst.st_mode) and lst.st_uid == 0:
                target = os.readlink(comp, dir_fd=parent_fd)
                target_parts = target.split("/")
                if ".." in target_parts or "." in target_parts:
                    raise OSError(f"Noncanonical root symlink target ({target}): {label}") from exc
                resolved_target = (
                    posixpath.normpath(target)
                    if target.startswith("/")
                    else posixpath.normpath(posixpath.join(posixpath.dirname(label), target))
                )
                # Validate every component of the symlink target chain with a strictly decremented budget.
                tok_ok, tok_reason = _verify_non_replaceable_dir_chain(
                    resolved_target, euid, allow_sticky_leaf=allow_root_sticky, _depth_limit=_depth_limit - 1
                )
                if not tok_ok:
                    raise OSError(f"Untrusted root symlink target ({resolved_target}): {tok_reason}") from exc
                try:
                    cfd = os.open(comp, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0), dir_fd=parent_fd)
                except PermissionError:
                    if allow_search_only and platform.system() == "Linux" and o_path:
                        cfd = os.open(comp, o_path | getattr(os, "O_DIRECTORY", 0), dir_fd=parent_fd)
                    else:
                        raise
            else:
                raise OSError(f"Untrusted symlink or non-directory in path chain: {label}") from exc
        else:
            raise
    try:
        _verify_dir_fd_non_replaceable(cfd, euid, label, allow_root_sticky=allow_root_sticky)
        return cfd
    except Exception:
        try:
            os.close(cfd)
        except OSError:
            pass
        raise


def _open_verified_dir_path_fd(
    dir_path: str,
    euid: int,
    require_owner_only_leaf: bool = False,
    allow_sticky_leaf: bool = False,
    _depth_limit: int = 16,
    return_missing_ancestor: bool = False,
) -> tuple:
    """Walk dir_path from '/' using O_DIRECTORY|O_NOFOLLOW FDs and return (ok, dir_fd_or_None, reason).

    When return_missing_ancestor=True and a path component is missing under a verified trusted
    ancestor, returns (False, ancestor_fd, 'missing_under_trusted_ancestor') so callers can sync
    the surviving ancestor before finalizing cleanup.
    """
    if os.name != "posix":
        return (True, None, "ok")
    if _depth_limit <= 0:
        return (False, None, "symlink_depth_exceeded")
    if not dir_path or not dir_path.startswith("/") or "\x00" in dir_path:
        return (False, None, "invalid_dir_path")
    norm = posixpath.normpath(dir_path)
    if norm != dir_path and not (dir_path.endswith("/") and dir_path.rstrip("/") == norm):
        return (False, None, f"noncanonical_dir_path:{dir_path}")
    parts = [p for p in norm.split("/") if p]
    cur_fd = -1
    try:
        cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        _verify_dir_fd_non_replaceable(cur_fd, euid, "/", allow_root_sticky=True)
        built = ""
        for idx, comp in enumerate(parts):
            built = f"{built}/{comp}"
            is_leaf = idx == len(parts) - 1
            try:
                next_fd = _open_verified_dir_step(
                    cur_fd,
                    comp,
                    euid,
                    built,
                    allow_root_sticky=(allow_sticky_leaf if is_leaf else True),
                    _depth_limit=_depth_limit,
                    allow_search_only=(not is_leaf),
                )
            except FileNotFoundError:
                if return_missing_ancestor:
                    anc_fd = cur_fd
                    cur_fd = -1
                    return (False, anc_fd, "missing_under_trusted_ancestor")
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        if require_owner_only_leaf:
            lst = os.fstat(cur_fd)
            if lst.st_uid != euid or (lst.st_mode & 0o077):
                os.close(cur_fd)
                cur_fd = -1
                return (False, None, f"dir_not_private:{norm}")
        ret_fd = cur_fd
        cur_fd = -1
        return (True, ret_fd, "ok")
    except OSError as exc:
        return (False, None, f"unsafe_dir_chain:{exc}")
    finally:
        if cur_fd != -1:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def _verify_non_replaceable_dir_chain(
    dir_path: str,
    euid: int,
    require_owner_only_leaf: bool = False,
    allow_sticky_leaf: bool = False,
    _depth_limit: int = 16,
) -> tuple:
    """Walk dir_path from '/' using O_DIRECTORY|O_NOFOLLOW FDs and verify no other user can replace entries."""
    ok, dir_fd, reason = _open_verified_dir_path_fd(
        dir_path,
        euid,
        require_owner_only_leaf=require_owner_only_leaf,
        allow_sticky_leaf=allow_sticky_leaf,
        _depth_limit=_depth_limit,
    )
    if dir_fd is not None:
        try:
            os.close(dir_fd)
        except OSError:
            pass
    return (ok, reason)


def _ensure_state_dir_durable(dir_path: str) -> None:
    """Walk from '/' via verified directory FDs, create missing components safely with fchmod(0o700), and fsync."""
    if os.name != "posix":
        os.makedirs(dir_path, mode=0o700, exist_ok=True)
        return
    if not dir_path or not dir_path.startswith("/") or "\x00" in dir_path:
        raise OSError(f"State directory must be an absolute path: {dir_path!r}")
    norm = os.path.normpath(dir_path)
    parts = [p for p in norm.split("/") if p]
    if not parts:
        raise OSError(f"Refusing to use root as state directory: {dir_path!r}")

    euid = os.geteuid()
    opened_user_fds = []
    cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _verify_dir_fd_non_replaceable(cur_fd, euid, "/", allow_root_sticky=True)
        built = ""
        for idx, comp in enumerate(parts):
            built = f"{built}/{comp}"
            is_leaf = idx == len(parts) - 1
            created = False
            next_fd = -1
            try:
                try:
                    next_fd = _open_verified_dir_step(
                        cur_fd,
                        comp,
                        euid,
                        built,
                        allow_root_sticky=(not is_leaf),
                        allow_search_only=(not is_leaf),
                    )
                except FileNotFoundError:
                    # Parent FD (cur_fd) has ALREADY been verified non-symlink and non-replaceable!
                    try:
                        os.mkdir(comp, 0o700, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    next_fd = _open_verified_dir_step(
                        cur_fd, comp, euid, built, allow_root_sticky=False
                    )
                    nst = os.fstat(next_fd)
                    if nst.st_uid != euid:
                        raise OSError(f"Newly opened state directory not owned by euid: {built}")
                    if created:
                        os.fchmod(next_fd, 0o700)
                        _durable_fsync(cur_fd)
                nst = os.fstat(next_fd)
                if is_leaf:
                    if nst.st_uid != euid:
                        raise OSError(f"State directory is not a user-owned directory: {built}")
                    if nst.st_mode & 0o077:
                        os.fchmod(next_fd, 0o700)
                        nst = os.fstat(next_fd)
                        if nst.st_mode & 0o077:
                            raise OSError(f"State directory must be private (0700): {built}")
                if nst.st_uid == euid:
                    o_path = getattr(os, "O_PATH", 0)
                    is_search_only = False
                    if o_path and fcntl is not None and hasattr(fcntl, "F_GETFL"):
                        try:
                            is_search_only = bool(fcntl.fcntl(next_fd, fcntl.F_GETFL) & o_path)
                        except OSError:
                            is_search_only = False
                    if not is_search_only:
                        opened_user_fds.append(next_fd)
                if cur_fd not in opened_user_fds:
                    os.close(cur_fd)
                cur_fd = next_fd
                next_fd = -1
            finally:
                if next_fd != -1 and next_fd != cur_fd and next_fd not in opened_user_fds:
                    try:
                        os.close(next_fd)
                    except OSError:
                        pass

        # Sync the last 4 user-owned directories in order (outermost -> innermost) to guarantee durability.
        for ufd in opened_user_fds[-4:]:
            _durable_fsync(ufd)
    finally:
        closed_ids = set()
        for ufd in opened_user_fds:
            closed_ids.add(ufd)
            try:
                os.close(ufd)
            except OSError:
                pass
        if cur_fd != -1 and cur_fd not in closed_ids:
            try:
                os.close(cur_fd)
            except OSError:
                pass


@contextlib.contextmanager
def _locked_pending_journal():
    if fcntl is None or not hasattr(fcntl, "flock"):
        raise OSError("POSIX fcntl.flock is required for pending retirement journal.")
    lock_path = _pending_lock_path()
    _ensure_state_dir_durable(os.path.dirname(lock_path))
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def _serialize_start_key(sk):
    if isinstance(sk, tuple):
        return list(sk)
    return sk


def _deserialize_start_key(val):
    if isinstance(val, list):
        return tuple(val)
    return val


def _load_pending_retirements_unlocked(euid: int) -> tuple:
    """Return (ok, items, reason). Only a confirmed missing journal returns (True, [], 'missing')."""
    path = _pending_retirements_path()
    status, data, _ = _inspect_regular_json_nofollow(path, euid, max_bytes=MAX_PENDING_JOURNAL_BYTES)
    if status == "missing":
        return (True, [], "missing")
    if status != "ok" or not isinstance(data, dict):
        return (False, [], f"pending_journal_{status}")
    items = data.get("pending")
    if not isinstance(items, list):
        return (False, [], "pending_journal_invalid_schema")
    return (True, items, "ok")


def _apply_lock_path() -> str:
    """Derive a per-UID lock path from the account database, independent of HOME and XDG_STATE_HOME."""
    return os.path.join(_account_state_dir(), "apply.lock")


@contextlib.contextmanager
def _exclusive_apply_lock():
    """Serialize --apply invocations non-blockingly so overlapping runs never race on brokers."""
    if fcntl is None or not hasattr(fcntl, "flock"):
        raise RuntimeError("POSIX fcntl.flock is required for --apply mode.")
    lock_path = _apply_lock_path()
    _ensure_state_dir_durable(os.path.dirname(lock_path))
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("Another codex-broker-reaper --apply invocation is already running.") from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def _is_valid_start_key(sk, system: str) -> bool:
    if system == "Linux":
        return type(sk) is int and sk >= 0
    if system == "Darwin":
        return isinstance(sk, tuple) and len(sk) == 2 and all(type(x) is int and x >= 0 for x in sk)
    return False


def _is_valid_recovery_obj(obj) -> bool:
    if not isinstance(obj, dict):
        return False
    if obj.get("pid") is not None or obj.get("endpoint") is not None:
        return False
    for k in ("logFile", "pidFile", "sessionDir"):
        if k in obj and obj[k] is not None and not isinstance(obj[k], str):
            return False
    return True


def _save_pending_retirements_unlocked(items: list) -> tuple:
    path = _pending_retirements_path()
    parent = os.path.dirname(path)
    try:
        _ensure_state_dir_durable(parent)
        if not items:
            try:
                os.unlink(path)
                _fsync_dir(parent)
            except FileNotFoundError:
                pass
            return (True, "ok")
        payload = (json.dumps({"pending": items}, indent=2) + "\n").encode("utf-8")
        if len(payload) > MAX_PENDING_JOURNAL_BYTES:
            return (False, "pending_journal_size_limit_exceeded")
        fd, tmp_path = tempfile.mkstemp(prefix=".pending-retirements.", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(payload)
                f.flush()
                _durable_fsync(f.fileno())
            os.replace(tmp_path, path)
            tmp_path = None
        finally:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        _fsync_dir(parent)
        return (True, "ok")
    except OSError as exc:
        return (False, f"pending_journal_save_failed:{exc}")


def _pending_entry_key(entry):
    """Return context- and start_key-qualified hashable tuple, or None if field types are invalid."""
    if not isinstance(entry, dict):
        return None
    pid = entry.get("pid")
    endpoint = entry.get("endpoint")
    bj_path = entry.get("path")
    dev = entry.get("dev")
    ino = entry.get("ino")
    ctx = entry.get("context")
    sk_raw = entry.get("start_key")
    if (
        type(pid) is not int
        or pid < 1
        or pid > 2_147_483_647
        or not isinstance(endpoint, str)
        or "\x00" in endpoint
        or not isinstance(bj_path, str)
        or "\x00" in bj_path
        or type(dev) is not int
        or type(ino) is not int
        or not isinstance(ctx, dict)
    ):
        return None
    sk_norm = _deserialize_start_key(sk_raw)
    if not (
        (type(sk_norm) is int)
        or (isinstance(sk_norm, tuple) and len(sk_norm) == 2 and all(type(x) is int for x in sk_norm))
    ):
        return None
    try:
        ctx_key = json.dumps(ctx, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        return None
    return (pid, sk_norm, endpoint, bj_path, dev, ino, ctx_key)


def _is_valid_broker_endpoint(endpoint) -> bool:
    if not isinstance(endpoint, str) or not endpoint or "\x00" in endpoint:
        return False
    if endpoint.startswith("unix:"):
        sock_path = endpoint[len("unix:") :]
        return bool(sock_path) and sock_path.startswith("/") and posixpath.normpath(sock_path) == sock_path
    return True


def _original_socket_still_present(
    endpoint: str,
    orig_sock_dev,
    orig_sock_ino,
    euid: int,
    orig_sock_dir_dev=None,
    orig_sock_dir_ino=None,
) -> tuple:
    """Check whether the broker's original Unix socket inode still exists without unlinking it.

    Returns (clear_allowed: bool, reason: str). Never unlinks by pathname; verifies the socket's
    containing parent directory identity (st_dev, st_ino) via a trusted directory FD and durably
    syncs removal/replacement.
    """
    if not endpoint or not endpoint.startswith("unix:"):
        return (True, "ok")
    sock_path = endpoint[len("unix:") :]
    if not sock_path or "\x00" in sock_path or not sock_path.startswith("/"):
        return (False, "invalid_socket_path")
    if os.name == "posix":
        sdir = os.path.dirname(sock_path)
        sname = os.path.basename(sock_path)
        s_ok, s_fd, s_reason = _open_verified_dir_path_fd(sdir, euid, return_missing_ancestor=True)
        if s_fd is None or (not s_ok and s_reason != "missing_under_trusted_ancestor"):
            if s_fd is not None:
                try:
                    os.close(s_fd)
                except OSError:
                    pass
            return (False, f"socket_dir_untrusted_for_sync:{s_reason}")
        try:
            st_sdir = os.fstat(s_fd)
            if orig_sock_dir_dev is not None and orig_sock_dir_ino is not None:
                if not s_ok:
                    if st_sdir.st_dev != orig_sock_dir_dev:
                        return (False, f"socket_mount_unavailable:{sock_path}")
                    _durable_fsync(s_fd)
                    return (False, f"socket_dir_removed_on_orig_mount:{sock_path}")
                if (st_sdir.st_dev, st_sdir.st_ino) != (orig_sock_dir_dev, orig_sock_dir_ino):
                    return (False, f"socket_dir_replaced_or_covered:{sock_path}")
            if orig_sock_dev is not None and st_sdir.st_dev != orig_sock_dev:
                return (False, f"socket_mount_unavailable:{sock_path}")
            if not s_ok:
                # Legacy entry without recorded sock_dir_ino: session dir removed on verified mount.
                _durable_fsync(s_fd)
                return (True, "socket_gone")
            try:
                st = os.lstat(sname, dir_fd=s_fd)
            except FileNotFoundError:
                _durable_fsync(s_fd)
                return (True, "socket_gone")
            if orig_sock_dev is None or orig_sock_ino is None:
                return (False, f"socket_present_unknown_id:{sock_path}")
            if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == (orig_sock_dev, orig_sock_ino):
                if st.st_uid != euid:
                    return (False, f"stale_socket_owner_changed:{sock_path}:uid={st.st_uid}")
                return (False, f"stale_socket_still_present:{sock_path}")
            _durable_fsync(s_fd)
            return (True, "socket_replaced_or_different")
        except OSError as exc:
            return (False, f"socket_stat_or_sync_failed:{exc}")
        finally:
            try:
                os.close(s_fd)
            except OSError:
                pass
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        return (True, "socket_gone")
    except OSError as exc:
        return (False, f"socket_stat_failed:{exc}")
    if orig_sock_dev is None or orig_sock_ino is None:
        return (False, f"socket_present_unknown_id:{sock_path}")
    if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == (orig_sock_dev, orig_sock_ino):
        if st.st_uid != euid:
            return (False, f"stale_socket_owner_changed:{sock_path}:uid={st.st_uid}")
        return (False, f"stale_socket_still_present:{sock_path}")
    return (True, "socket_replaced_or_different")


def _should_clear_broker_refs(sock_ok: bool, sock_reason: str) -> bool:
    """Return True when broker.json endpoint and cleanup paths should be cleared (Phase 2).

    Covers confirmed socket cleanup (sock_ok=True) and vanished/replaced session directories where
    the old pathname could later be reused; callers still retain the journal when sock_ok is False.
    """
    return sock_ok or sock_reason.startswith(
        ("socket_dir_replaced_or_covered:", "socket_dir_removed_on_orig_mount:")
    )


def _is_valid_context(ctx) -> bool:
    if not isinstance(ctx, dict):
        return False
    sys_name = ctx.get("system")
    if sys_name not in ("Linux", "Darwin"):
        return False
    if (
        not isinstance(ctx.get("machine_id"), str)
        or not ctx.get("machine_id")
        or ctx.get("machine_id") == "unreadable"
    ):
        return False
    if sys_name == "Linux" and (
        not isinstance(ctx.get("pid_ns"), str)
        or not ctx.get("pid_ns")
        or ctx.get("pid_ns") == "unreadable"
        or not isinstance(ctx.get("mnt_ns"), str)
        or not ctx.get("mnt_ns")
        or ctx.get("mnt_ns") == "unreadable"
        or not isinstance(ctx.get("time_ns"), str)
        or not ctx.get("time_ns")
        or ctx.get("time_ns") == "unreadable"
        or not isinstance(ctx.get("boot_id"), str)
        or not ctx.get("boot_id")
        or ctx.get("boot_id") == "unreadable"
    ):
        return False
    if sys_name == "Darwin" and (
        not isinstance(ctx.get("boot_id"), str)
        or not ctx.get("boot_id")
        or ctx.get("boot_id") == "unreadable"
    ):
        return False
    return ctx.get("root_dev_ino") is not None


def _decode_pending_images(entry: dict, endpoint: str = None, rec_obj=None):
    """Decode and cross-validate (orig_bytes, phase1_bytes, phase2_bytes) against original JSON and retired_payload."""
    vals = []
    for k in ("orig_b64", "phase1_b64", "phase2_b64"):
        raw_b64 = entry.get(k)
        if not isinstance(raw_b64, str) or not raw_b64:
            return None
        try:
            decoded = base64.b64decode(raw_b64, validate=True)
        except (ValueError, TypeError):
            return None
        if not decoded or len(decoded) > MAX_BROKER_JSON_BYTES:
            return None
        vals.append(decoded)
    ob, p1b, p2b = vals
    if not (len(ob) == len(p1b) == len(p2b)):
        return None
    try:
        orig_obj = _strict_json_loads(ob.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(orig_obj, dict):
        return None
    exp_ep = endpoint if endpoint is not None else entry.get("endpoint")
    exp_rec = rec_obj if rec_obj is not None else entry.get("retired_payload")
    exp_pid = entry.get("pid")
    if not _is_valid_broker_endpoint(exp_ep) or not isinstance(exp_rec, dict):
        return None
    if orig_obj.get("endpoint") != exp_ep:
        return None
    orig_pid = orig_obj.get("pid")
    if orig_pid is not None and not (type(exp_pid) is int and _json_num_equals_pid(orig_pid, exp_pid)):
        return None
    expected_p2_obj = _build_retired_broker_json_obj(orig_obj)
    expected_p1_obj = _build_retired_broker_json_obj(orig_obj, keep_endpoint=exp_ep)
    if exp_rec != expected_p2_obj:
        return None
    if _encode_fitted_broker_json(expected_p1_obj, len(ob)) != p1b:
        return None
    if _encode_fitted_broker_json(expected_p2_obj, len(ob)) != p2b:
        return None
    return (ob, p1b, p2b)


def _is_valid_workers_list(workers, system: str) -> bool:
    if not isinstance(workers, list):
        return False
    for item in workers:
        if not isinstance(item, dict):
            return False
        wpid = item.get("pid")
        wsk = _deserialize_start_key(item.get("start_key"))
        if type(wpid) is not int or not (1 <= wpid <= 2_147_483_647):
            return False
        if not _is_valid_start_key(wsk, system):
            return False
    return True


def _validate_pending_entry(entry: dict, system: str) -> bool:
    key = _pending_entry_key(entry)
    if key is None:
        return False
    pid, sk, endpoint, bj_path, _, _, _ = key
    rec_obj = entry.get("retired_payload")
    ws_dev = entry.get("ws_dir_dev")
    ws_ino = entry.get("ws_dir_ino")
    s_dev = entry.get("sock_dev")
    s_ino = entry.get("sock_ino")
    sd_dev = entry.get("sock_dir_dev")
    sd_ino = entry.get("sock_dir_ino")
    return (
        1 <= pid <= 2_147_483_647
        and _is_valid_broker_endpoint(endpoint)
        and os.path.isabs(bj_path)
        and _is_valid_start_key(sk, system)
        and (rec_obj is not None and _is_valid_recovery_obj(rec_obj))
        and _decode_pending_images(entry, endpoint=endpoint, rec_obj=rec_obj) is not None
        and _is_valid_workers_list(entry.get("workers"), system)
        and type(ws_dev) is int
        and type(ws_ino) is int
        and (s_dev is None or type(s_dev) is int)
        and (s_ino is None or type(s_ino) is int)
        and (sd_dev is None or type(sd_dev) is int)
        and (sd_ino is None or type(sd_ino) is int)
    )


def record_pending_retirements(
    pinned_records: list,
    broker_pid: int,
    b_sk,
    endpoint: str,
    euid: int,
    orig_sock_id=None,
    orig_sock_dir_id=None,
    ctx=None,
    tree_start_keys=None,
) -> tuple:
    """Persist pending broker.json retirement intent under lock BEFORE final idle checks and shutdown.

    Returns (ok, added_keys, reason) where added_keys contains only keys newly inserted by this call.
    """
    if ctx is None:
        ctx = get_process_namespace_context()
    if not _is_valid_context(ctx):
        return (False, set(), "unverifiable_namespace_context")
    if not _is_valid_broker_endpoint(endpoint):
        return (False, set(), "invalid_broker_endpoint")
    if not _is_valid_start_key(b_sk, ctx.get("system", "")):
        return (False, set(), "invalid_broker_start_key")
    workers_ser = []
    if isinstance(tree_start_keys, dict):
        for w_pid, w_sk in sorted(tree_start_keys.items()):
            if w_pid == broker_pid:
                continue
            if not _is_valid_start_key(w_sk, ctx.get("system", "")):
                return (False, set(), f"invalid_worker_start_key:{w_pid}")
            workers_ser.append({"pid": w_pid, "start_key": _serialize_start_key(w_sk)})
    sk_ser = _serialize_start_key(b_sk)
    sk_norm = _deserialize_start_key(sk_ser)
    ctx_key = json.dumps(ctx, sort_keys=True, separators=(",", ":"))
    sock_dev = orig_sock_id[0] if (isinstance(orig_sock_id, tuple) and len(orig_sock_id) == 2) else None
    sock_ino = orig_sock_id[1] if (isinstance(orig_sock_id, tuple) and len(orig_sock_id) == 2) else None
    sock_dir_dev = (
        orig_sock_dir_id[0] if (isinstance(orig_sock_dir_id, tuple) and len(orig_sock_dir_id) == 2) else None
    )
    sock_dir_ino = (
        orig_sock_dir_id[1] if (isinstance(orig_sock_dir_id, tuple) and len(orig_sock_dir_id) == 2) else None
    )
    try:
        with _locked_pending_journal():
            ok, existing, reason = _load_pending_retirements_unlocked(euid)
            if not ok:
                return (False, set(), reason)
            existing_by_key = {}
            for e in existing:
                ek = _pending_entry_key(e)
                if ek is None:
                    return (False, set(), "pending_journal_invalid_entry_schema")
                existing_by_key[ek] = e
            expected_broker_keys = {
                ek
                for ek in existing_by_key
                if ek[0] == broker_pid and ek[1] == sk_norm and ek[6] == ctx_key
            }
            if not pinned_records:
                if expected_broker_keys:
                    missing_paths = sorted(existing_by_key[k]["path"] for k in expected_broker_keys)
                    return (False, set(), f"unpinned_pending_records:{','.join(missing_paths)}")
                return (True, set(), "none")
            added_keys = set()
            pinned_keys = set()
            for item in pinned_records:
                bj_path, _, dev, ino = item[:4]
                rec_obj = item[4] if len(item) >= 5 else {"pid": None, "endpoint": None, "retiredBy": "codex-broker-reaper"}
                orig_b64 = base64.b64encode(item[5]).decode("ascii") if len(item) >= 6 and isinstance(item[5], bytes) else None
                p1_b64 = base64.b64encode(item[6]).decode("ascii") if len(item) >= 7 and isinstance(item[6], bytes) else None
                p2_b64 = base64.b64encode(item[7]).decode("ascii") if len(item) >= 8 and isinstance(item[7], bytes) else None
                ws_dir = os.path.dirname(bj_path)
                try:
                    ws_st = os.stat(ws_dir)
                except OSError as exc:
                    return (False, set(), f"unverifiable_workspace_dir:{ws_dir}:{exc}")
                entry = {
                    "pid": broker_pid,
                    "start_key": sk_ser,
                    "endpoint": endpoint,
                    "path": bj_path,
                    "dev": dev,
                    "ino": ino,
                    "ws_dir_dev": ws_st.st_dev,
                    "ws_dir_ino": ws_st.st_ino,
                    "sock_dev": sock_dev,
                    "sock_ino": sock_ino,
                    "sock_dir_dev": sock_dir_dev,
                    "sock_dir_ino": sock_dir_ino,
                    "orig_b64": orig_b64,
                    "phase1_b64": p1_b64,
                    "phase2_b64": p2_b64,
                    "context": ctx,
                    "retired_payload": rec_obj,
                    "workers": workers_ser,
                }
                key = _pending_entry_key(entry)
                if key is None:
                    return (False, set(), f"invalid_pending_entry:{bj_path}")
                pinned_keys.add(key)
                if key in existing_by_key:
                    prev = existing_by_key[key]
                    if (
                        not _validate_pending_entry(prev, ctx.get("system", ""))
                        or prev.get("ws_dir_dev") != ws_st.st_dev
                        or prev.get("ws_dir_ino") != ws_st.st_ino
                        or prev.get("sock_dev") != sock_dev
                        or prev.get("sock_ino") != sock_ino
                        or prev.get("sock_dir_dev") != sock_dir_dev
                        or prev.get("sock_dir_ino") != sock_dir_ino
                        or prev.get("retired_payload") != rec_obj
                        or orig_b64 not in (prev.get("orig_b64"), prev.get("phase1_b64"), prev.get("phase2_b64"))
                        or prev.get("phase1_b64") != p1_b64
                        or prev.get("phase2_b64") != p2_b64
                    ):
                        return (False, set(), f"existing_pending_entry_invalid_or_stale:{bj_path}")
                    # Union any newly observed worker identities into the existing entry so none are lost.
                    if workers_ser:
                        prev_workers = list(prev.get("workers") or [])
                        seen_w = {(w["pid"], json.dumps(w["start_key"], sort_keys=True)) for w in prev_workers}
                        for w in workers_ser:
                            wk = (w["pid"], json.dumps(w["start_key"], sort_keys=True))
                            if wk not in seen_w:
                                prev_workers.append(w)
                                seen_w.add(wk)
                        prev["workers"] = prev_workers
                else:
                    if not _validate_pending_entry(entry, ctx.get("system", "")):
                        return (False, set(), f"invalid_pending_entry:{bj_path}")
                    existing.append(entry)
                    existing_by_key[key] = entry
                    added_keys.add(key)
            missing_keys = expected_broker_keys - pinned_keys
            if missing_keys:
                missing_paths = sorted(existing_by_key[k]["path"] for k in missing_keys)
                return (False, set(), f"unpinned_pending_records:{','.join(missing_paths)}")
            save_ok, save_reason = _save_pending_retirements_unlocked(existing)
            if not save_ok:
                return (False, set(), save_reason)
            return (True, added_keys, "ok")
    except OSError as exc:
        return (False, set(), f"pending_journal_lock_failed:{exc}")


def remove_pending_retirements(keys_to_remove: set, euid: int, check_workers: bool = False) -> tuple:
    """Remove completed or aborted retirement intent keys from the locked pending journal.

    When check_workers=True, refuses to drop any entry whose persisted worker identities are
    malformed or not yet confirmed dead (so reparented workers from prior attempts are never lost).
    """
    if not keys_to_remove:
        return (True, "none")
    try:
        with _locked_pending_journal():
            ok, existing, reason = _load_pending_retirements_unlocked(euid)
            if not ok:
                return (False, reason)
            kept = []
            retained_reasons = []
            for e in existing:
                ek = _pending_entry_key(e)
                if ek is not None and ek in keys_to_remove:
                    if check_workers:
                        ectx = e.get("context") if isinstance(e, dict) else None
                        esys = ectx.get("system", "") if isinstance(ectx, dict) else ""
                        workers = e.get("workers") if isinstance(e, dict) else None
                        if not _is_valid_workers_list(workers, esys):
                            kept.append(e)
                            retained_reasons.append(f"invalid_workers_schema:{e.get('path') or '<unknown>'}")
                            continue
                        surv = []
                        for w_item in workers or []:
                            w_pid = w_item.get("pid")
                            w_sk = _deserialize_start_key(w_item.get("start_key"))
                            w_st = classify_member_state(w_pid, w_sk, euid)
                            if not is_original_process_dead(w_st):
                                surv.append(f"{w_pid}:{w_st}")
                        if surv:
                            kept.append(e)
                            retained_reasons.append(f"surviving_journaled_workers:{','.join(surv)}")
                            continue
                    continue
                kept.append(e)
            save_ok, save_reason = _save_pending_retirements_unlocked(kept)
            if not save_ok:
                return (False, save_reason)
            if retained_reasons:
                return (False, ";".join(retained_reasons))
            return (True, "ok")
    except OSError as exc:
        return (False, f"pending_journal_lock_failed:{exc}")


def count_pending_retirements_for_context(euid: int) -> tuple:
    """Return (retryable_count, prior_boot_paths, errors) from the locked pending journal."""
    ctx = get_process_namespace_context()
    try:
        with _locked_pending_journal():
            ok, items, reason = _load_pending_retirements_unlocked(euid)
            if not ok:
                return (0, [], [reason])
            retryable = 0
            prior_boot_paths = []
            malformed_errs = []
            for e in items:
                if not isinstance(e, dict):
                    malformed_errs.append("invalid_pending_entry:non_dict")
                    continue
                ectx = e.get("context")
                if not _is_valid_context(ectx) or _pending_entry_key(e) is None:
                    malformed_errs.append(f"invalid_pending_entry_schema:{e.get('path') or '<unknown>'}")
                    continue
                if ectx == ctx:
                    retryable += 1
                elif _is_same_host_prior_boot(ectx, ctx):
                    prior_boot_paths.append(str(e.get("path") or "<unknown>"))
                elif _is_same_host_same_boot_other_ns(ectx, ctx):
                    malformed_errs.append(
                        f"other_namespace_unresolved_retirement:{e.get('path') or '<unknown>'} "
                        "(re-run in original namespace or inspect manually)"
                    )
            return (retryable, prior_boot_paths, malformed_errs)
    except OSError as exc:
        return (0, [], [f"pending_journal_lock_failed:{exc}"])


def reconcile_pending_retirements(euid: int) -> tuple:
    """Reconcile deferred broker.json retirements in the same host + PID/mount namespace once dead."""
    ctx = get_process_namespace_context()
    if not _is_valid_context(ctx):
        return (0, 0, ["unverifiable_namespace_context"])
    try:
        with _locked_pending_journal():
            ok, items, reason = _load_pending_retirements_unlocked(euid)
            if not ok:
                return (0, 0, [reason])
            if not items:
                return (0, 0, [])
            kept = []
            retired_count = 0
            errors = []
            rdwr_flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            for entry in items:
                if not isinstance(entry, dict):
                    errors.append("invalid_pending_entry:non_dict")
                    kept.append(entry)
                    continue
                entry_ctx = entry.get("context")
                if not _is_valid_context(entry_ctx) or _pending_entry_key(entry) is None:
                    kept.append(entry)
                    errors.append(f"invalid_pending_entry_schema:{entry.get('path') or '<unknown>'}")
                    continue
                if entry_ctx != ctx:
                    if _is_same_host_prior_boot(entry_ctx, ctx):
                        kept.append(entry)
                        errors.append(f"prior_boot_unresolved_retirement:{entry.get('path')}")
                    elif _is_same_host_same_boot_other_ns(entry_ctx, ctx):
                        kept.append(entry)
                        errors.append(
                            f"other_namespace_unresolved_retirement:{entry.get('path')} "
                            "(re-run in original namespace or inspect manually)"
                        )
                    else:
                        # Valid context from a different host: leave untouched.
                        kept.append(entry)
                    continue
                key = _pending_entry_key(entry)
                if key is None:
                    kept.append(entry)
                    errors.append("invalid_pending_entry_schema:key")
                    continue
                pid, sk, endpoint, bj_path, orig_dev, orig_ino, _ = key
                rec_obj = entry.get("retired_payload")
                expected_ws_dev = entry.get("ws_dir_dev")
                expected_ws_ino = entry.get("ws_dir_ino")
                orig_sock_dev = entry.get("sock_dev")
                orig_sock_ino = entry.get("sock_ino")
                orig_sock_dir_dev = entry.get("sock_dir_dev")
                orig_sock_dir_ino = entry.get("sock_dir_ino")
                images = _decode_pending_images(entry, endpoint=endpoint, rec_obj=rec_obj)
                if (
                    pid <= 0
                    or pid > 2_147_483_647
                    or not _is_valid_broker_endpoint(endpoint)
                    or not os.path.isabs(bj_path)
                    or not _is_valid_start_key(sk, ctx.get("system", ""))
                    or rec_obj is None
                    or not _is_valid_recovery_obj(rec_obj)
                    or images is None
                    or not _is_valid_workers_list(entry.get("workers"), ctx.get("system", ""))
                    or type(expected_ws_dev) is not int
                    or type(expected_ws_ino) is not int
                    or (orig_sock_dev is not None and type(orig_sock_dev) is not int)
                    or (orig_sock_ino is not None and type(orig_sock_ino) is not int)
                    or (orig_sock_dir_dev is not None and type(orig_sock_dir_dev) is not int)
                    or (orig_sock_dir_ino is not None and type(orig_sock_dir_ino) is not int)
                ):
                    kept.append(entry)
                    errors.append(f"invalid_pending_entry_schema:{bj_path}")
                    continue
                ob, p1b, p2b = images
                torn_transitions = [(ob, p1b), (p1b, p2b), (ob, p2b)]

                # Revalidate workspace directory trust chain AND (dev, ino) via a verified directory FD
                # before any replay lookup, write, or sync so writable/replaceable dirs cannot trick replay.
                ws_dir = os.path.dirname(bj_path)
                bj_name = os.path.basename(bj_path)
                ws_ok, ws_fd, ws_reason = _open_verified_dir_path_fd(
                    ws_dir, euid, return_missing_ancestor=True
                )
                if not ws_ok:
                    if ws_fd is not None:
                        try:
                            os.close(ws_fd)
                        except OSError:
                            pass
                    # Never auto-drop a pending retirement when the workspace directory disappeared:
                    # POSIX cannot distinguish deletion from a rename or unmounted same-fs bind mount
                    # that could later re-expose an unneutralized broker.json.
                    kept.append(entry)
                    if ws_reason == "missing_under_trusted_ancestor":
                        errors.append(
                            f"{bj_path}:workspace_dir_missing_on_replay "
                            f"(verify deletion/unmount; journal: {_pending_retirements_path()})"
                        )
                    else:
                        errors.append(f"{bj_path}:workspace_dir_untrusted_on_replay:{ws_reason}")
                    continue
                if ws_fd is None:
                    kept.append(entry)
                    errors.append(f"{bj_path}:workspace_dir_untrusted_on_replay:no_fd")
                    continue
                try:
                    try:
                        ws_st = os.fstat(ws_fd)
                    except OSError:
                        kept.append(entry)
                        errors.append(f"{bj_path}:workspace_dir_missing_on_replay")
                        continue
                    if (ws_st.st_dev, ws_st.st_ino) != (expected_ws_dev, expected_ws_ino):
                        kept.append(entry)
                        errors.append(f"{bj_path}:workspace_dir_mount_mismatch")
                        continue

                    state = classify_member_state(pid, sk, euid)
                    if not is_original_process_dead(state):
                        # If the same verified broker is alive AND a prior phase-1 write left a torn
                        # record on the recorded inode, complete phase-1 repair (preserving endpoint).
                        if state == "alive_same" and ob is not None and p1b is not None:
                            try:
                                fd_live = os.open(bj_name, rdwr_flags, dir_fd=ws_fd)
                            except OSError:
                                fd_live = -1
                            if fd_live != -1:
                                try:
                                    cur_b = _read_raw_fd_bytes(fd_live)
                                    if (
                                        cur_b is not None
                                        and cur_b != ob
                                        and cur_b != p1b
                                        and _is_verified_torn_transition(cur_b, ob, p1b)
                                    ):
                                        rep = retire_pinned_broker_json_fd(
                                            fd_live,
                                            orig_dev,
                                            orig_ino,
                                            pid,
                                            endpoint,
                                            euid,
                                            recovery_obj=rec_obj,
                                            clear_endpoint=False,
                                            torn_transitions=[(ob, p1b)],
                                            expected_source_bytes=(ob, p1b),
                                        )
                                        if rep not in ("retired", "deferred_live_claude"):
                                            errors.append(f"{bj_path}:phase1_repair_{rep}")
                                finally:
                                    try:
                                        os.close(fd_live)
                                    except OSError:
                                        pass
                        kept.append(entry)
                        continue

                    surviving_workers = []
                    alive_tracked_pids = set()
                    for w_item in entry.get("workers") or []:
                        w_pid = w_item.get("pid")
                        w_sk = _deserialize_start_key(w_item.get("start_key"))
                        w_st = classify_member_state(w_pid, w_sk, euid)
                        if not is_original_process_dead(w_st):
                            surviving_workers.append(f"{w_pid}:{w_st}")
                            if w_st == "alive_same":
                                alive_tracked_pids.add(w_pid)
                    if state == "reused":
                        # Confirmed PID reuse proves the original process group no longer exists under this PGID.
                        pgid_ok, pgid_surv, pgid_reason = (True, [], "ok")
                    else:
                        # Exclude ONLY still-live original tracked workers so a new group member reusing
                        # a dead worker's PID is never skipped.
                        pgid_ok, pgid_surv, pgid_reason = list_pgid_survivors(pid, euid, alive_tracked_pids)

                    sock_ok, sock_reason = _original_socket_still_present(
                        endpoint,
                        orig_sock_dev,
                        orig_sock_ino,
                        euid,
                        orig_sock_dir_dev=orig_sock_dir_dev,
                        orig_sock_dir_ino=orig_sock_dir_ino,
                    )
                    try:
                        fd = os.open(bj_name, rdwr_flags, dir_fd=ws_fd)
                    except (FileNotFoundError, NotADirectoryError):
                        # broker.json is absent inside the verified original workspace directory
                        # (e.g. plugin SessionEnd already completed cleanup and removed both broker.json
                        # and the session directory). Require confirmed socket cleanup (socket_gone,
                        # replaced, or session dir durably removed on the original mount); retain and
                        # report any inspection, mount-covering, or durability failure.
                        if not sock_ok and not sock_reason.startswith("socket_dir_removed_on_orig_mount:"):
                            kept.append(entry)
                            errors.append(f"{bj_path}:{sock_reason}")
                        else:
                            # Sync the verified workspace directory FD before forgetting a missing record.
                            try:
                                _durable_fsync(ws_fd)
                            except OSError as exc:
                                kept.append(entry)
                                errors.append(f"{bj_path}:workspace_dir_sync_failed:{exc}")
                            else:
                                replay_blockers = []
                                if surviving_workers:
                                    replay_blockers.append(
                                        f"surviving_workers_on_replay:{','.join(surviving_workers)}"
                                    )
                                if not pgid_ok:
                                    replay_blockers.append(pgid_reason)
                                elif pgid_surv:
                                    replay_blockers.append(f"untracked_pgid_survivors:{pgid_surv}")
                                if replay_blockers:
                                    kept.append(entry)
                                    errors.append(f"{bj_path}:{';'.join(replay_blockers)}")
                        continue
                    except OSError as exc:
                        kept.append(entry)
                        errors.append(f"{bj_path}:open_failed:{exc}")
                        continue
                    try:
                        # When the original session directory disappeared or was replaced/covered
                        # after broker death, clear stale endpoint + cleanup paths in broker.json
                        # (Phase 2) so a later SessionEnd cannot act on reused pathnames, while STILL
                        # retaining the journal entry for operator inspection when sock_ok is False.
                        # When only Phase 1 is authorized, restrict torn-write repair strictly to
                        # the original -> Phase-1 transition.
                        clear_refs = _should_clear_broker_refs(sock_ok, sock_reason)
                        allowed_torn = torn_transitions if clear_refs else [(ob, p1b)]
                        res = retire_pinned_broker_json_fd(
                            fd,
                            orig_dev,
                            orig_ino,
                            pid,
                            endpoint,
                            euid,
                            recovery_obj=rec_obj,
                            clear_endpoint=clear_refs,
                            torn_transitions=allowed_torn,
                            expected_source_bytes=(ob, p1b, p2b) if clear_refs else (ob, p1b),
                        )
                        if not sock_ok:
                            kept.append(entry)
                            tag = "refs_neutralized" if clear_refs else "pid_neutralize"
                            errors.append(f"{bj_path}:{sock_reason}({tag}={res})")
                        elif res in ("retired", "replaced_skipped"):
                            # Always verify the live entry inside ws_fd does not still contain the dead
                            # broker's PID, retired endpoint, or original cleanup paths before clearing intent.
                            live_safe, live_reason = _live_path_safe_to_clear_intent(
                                bj_path,
                                pid,
                                euid,
                                retired_endpoint=endpoint,
                                retired_cleanup_paths=_extract_cleanup_paths_from_bytes(ob),
                                sync_for_clear=True,
                                ws_fd=ws_fd,
                            )
                            if not live_safe:
                                kept.append(entry)
                                errors.append(f"{bj_path}:{live_reason}")
                            else:
                                if res == "retired":
                                    retired_count += 1
                                replay_blockers = []
                                if surviving_workers:
                                    replay_blockers.append(
                                        f"surviving_workers_on_replay:{','.join(surviving_workers)}"
                                    )
                                if not pgid_ok:
                                    replay_blockers.append(pgid_reason)
                                elif pgid_surv:
                                    replay_blockers.append(f"untracked_pgid_survivors:{pgid_surv}")
                                if replay_blockers:
                                    kept.append(entry)
                                    errors.append(f"{bj_path}:{';'.join(replay_blockers)}")
                            continue
                        elif res == "deferred_live_claude":
                            kept.append(entry)
                        else:
                            kept.append(entry)
                            errors.append(f"{bj_path}:{res}")
                    finally:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                finally:
                    try:
                        os.close(ws_fd)
                    except OSError:
                        pass
            save_ok, save_reason = _save_pending_retirements_unlocked(kept)
            if not save_ok:
                errors.append(save_reason)
            return (retired_count, len(kept), errors)
    except OSError as exc:
        return (0, 0, [f"pending_journal_lock_failed:{exc}"])


def verify_peer_identity(sock, broker_pid: int, expected_start_key, euid: int) -> tuple:
    """Verify connected AF_UNIX peer PID, UID, and kernel start key before sending any RPC bytes."""
    system = platform.system()
    if system == "Linux":
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, LINUX_SO_PEERCRED, struct.calcsize("@iII"))
            peer_pid, peer_uid, _ = struct.unpack("@iII", raw)
        except OSError as exc:
            return (False, f"so_peercred_failed:{exc}")
    elif system == "Darwin":
        try:
            pid_raw = sock.getsockopt(MACOS_SOL_LOCAL, MACOS_LOCAL_PEERPID, struct.calcsize("i"))
            peer_pid = struct.unpack("i", pid_raw)[0]
            cred_raw = sock.getsockopt(MACOS_SOL_LOCAL, MACOS_LOCAL_PEERCRED, 76)
            cr_version, peer_uid = struct.unpack_from("@II", cred_raw, 0)
            if cr_version != 0:
                return (False, f"unexpected_xucred_version:{cr_version}")
        except (OSError, struct.error) as exc:
            return (False, f"local_peerpid_failed:{exc}")
    else:
        return (False, f"unsupported_platform:{system}")

    if peer_pid != broker_pid or peer_uid != euid:
        return (False, f"peer_mismatch:pid={peer_pid},uid={peer_uid}")

    info = get_proc_info(broker_pid)
    if not info or info[0] != euid or info[2] != expected_start_key:
        return (False, "broker_identity_changed")
    return (True, "ok")


def connect_and_verify_broker_socket(
    sock_path: str, broker_pid: int, expected_start_key, euid: int, timeout: float = 5.0
) -> tuple:
    """Connect to broker AF_UNIX socket and verify peer PID/UID/start_key BEFORE mutating state.

    Returns (sock_or_None, reason). Caller must close returned socket.
    """
    if not sock_path:
        return (None, "missing_socket_path")
    try:
        st = os.lstat(sock_path)
    except OSError:
        return (None, "socket_missing")
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != euid:
        return (None, "socket_unowned_or_invalid")

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    deadline = time.monotonic() + max(0.1, timeout)
    try:
        rem = deadline - time.monotonic()
        if rem <= 0:
            sock.close()
            return (None, "rpc_timeout")
        sock.settimeout(rem)
        sock.connect(sock_path)
        ok, reason = verify_peer_identity(sock, broker_pid, expected_start_key, euid)
        if not ok:
            sock.close()
            return (None, reason)
        return (sock, "ok")
    except socket.timeout:
        try:
            sock.close()
        except OSError:
            pass
        return (None, "rpc_timeout")
    except OSError as exc:
        try:
            sock.close()
        except OSError:
            pass
        return (None, f"rpc_io_error:{exc}")


def send_shutdown_on_verified_socket(sock, timeout: float = 5.0) -> tuple:
    """Send broker/shutdown JSON-RPC on an already peer-verified socket and require valid ACK.

    Returns (acked: bool, delivered_possibly: bool, reason: str).
    """
    deadline = time.monotonic() + max(0.1, timeout)
    sent_attempted = False
    try:
        payload = b'{"id":1,"method":"broker/shutdown","params":{}}\n'
        rem = deadline - time.monotonic()
        if rem <= 0:
            return (False, False, "rpc_timeout")
        sock.settimeout(rem)
        sent_attempted = True
        sock.sendall(payload)

        buf = bytearray()
        while len(buf) < MAX_RPC_REPLY_BYTES:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return (False, True, "rpc_timeout")
            sock.settimeout(rem)
            budget = MAX_RPC_REPLY_BYTES - len(buf)
            chunk = sock.recv(min(4096, budget))
            if not chunk:
                break
            if len(chunk) > budget:
                return (False, True, "rpc_reply_too_large")
            buf.extend(chunk)
            nl = buf.find(b"\n")
            if nl != -1:
                line = bytes(buf[:nl])
                try:
                    reply = _strict_json_loads(line.decode("utf-8"))
                except (ValueError, UnicodeDecodeError, RecursionError):
                    return (False, True, "invalid_json_rpc_reply")
                if (
                    isinstance(reply, dict)
                    and type(reply.get("id")) is int
                    and reply.get("id") == 1
                    and "error" not in reply
                    and "result" in reply
                    and isinstance(reply.get("result"), dict)
                    and len(reply.get("result")) == 0
                ):
                    return (True, True, "acked")
                return (False, True, "unexpected_json_rpc_reply")
        if len(buf) >= MAX_RPC_REPLY_BYTES:
            return (False, True, "rpc_reply_too_large")
        return (False, True, "no_rpc_ack")
    except socket.timeout:
        return (False, sent_attempted, "rpc_timeout")
    except OSError as exc:
        return (False, sent_attempted, f"rpc_io_error:{exc}")


def send_verified_broker_shutdown(
    sock_path: str, broker_pid: int, expected_start_key, euid: int, timeout: float = 5.0
) -> tuple:
    """Connect to broker socket, verify peer identity, send broker/shutdown, and require valid JSON-RPC ACK."""
    sock, reason = connect_and_verify_broker_socket(sock_path, broker_pid, expected_start_key, euid, timeout=timeout)
    if sock is None:
        return (False, False, reason)
    try:
        return send_shutdown_on_verified_socket(sock, timeout=timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _linux_proc_matches_caller_pid_ns() -> tuple:
    """Verify mounted /proc uses the caller's PID namespace before opening pidfds."""
    try:
        proc_self = os.readlink("/proc/self")
        if proc_self != str(os.getpid()):
            return (False, f"proc_pid_ns_mismatch:self={proc_self}:getpid={os.getpid()}")
        os.readlink("/proc/self/ns/pid")
    except OSError as exc:
        return (False, f"proc_pid_ns_check_failed:{exc}")
    return (True, "ok")


def _verify_pidfd_matches_pid(fd: int, expected_pid: int) -> bool:
    """Confirm /proc/self/fdinfo/<fd> reports Pid: <expected_pid> in mounted /proc's PID namespace."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("Pid:"):
                    return line.split(":", 1)[1].strip() == str(expected_pid)
    except OSError:
        return False
    return False


def pin_tree_pidfds(tree_start_keys: dict, euid: int) -> tuple:
    """Pin every live non-zombie member of tree_start_keys via Linux os.pidfd_open and re-verify start keys."""
    if platform.system() != "Linux" or not hasattr(os, "pidfd_open"):
        return (None, "pidfd_unsupported")
    ns_ok, ns_reason = _linux_proc_matches_caller_pid_ns()
    if not ns_ok:
        return (None, ns_reason)
    pidfds = {}
    self_pid = os.getpid()
    try:
        for pid, expected_sk in tree_start_keys.items():
            if pid == self_pid:
                close_pidfds(pidfds)
                return (None, f"reaper_in_target_tree:{pid}")
            pre_st = classify_member_state(pid, expected_sk, euid)
            if pre_st == "gone" and is_zombie(pid):
                continue
            fd = os.pidfd_open(pid, 0)
            pidfds[pid] = fd
            if not _verify_pidfd_matches_pid(fd, pid):
                close_pidfds(pidfds)
                return (None, f"pidfd_ns_verify_failed:{pid}")
            post_st = classify_member_state(pid, expected_sk, euid)
            if post_st == "gone" and is_zombie(pid):
                pidfds.pop(pid, None)
                try:
                    os.close(fd)
                except OSError:
                    pass
                continue
            if post_st != "alive_same":
                close_pidfds(pidfds)
                return (None, f"member_changed_during_pin:{pid}")
        return (pidfds, "ok")
    except OSError as exc:
        close_pidfds(pidfds)
        return (None, f"pidfd_open_failed:{exc}")


def close_pidfds(pidfds) -> None:
    if not pidfds:
        return
    for fd in pidfds.values():
        try:
            os.close(fd)
        except OSError:
            pass
    pidfds.clear()


def wait_for_tree_exit(tree_start_keys: dict, euid: int, timeout_sec: float) -> list:
    """Poll until all tracked members are positively dead or timeout expires. Returns remaining PIDs."""
    deadline = time.monotonic() + max(0.0, timeout_sec)
    while True:
        remaining = [
            pid
            for pid, sk in tree_start_keys.items()
            if not is_original_process_dead(classify_member_state(pid, sk, euid))
        ]
        if not remaining or time.monotonic() >= deadline:
            return remaining
        time.sleep(0.1)


def sample_surviving_members_idle(tree_start_keys: dict, euid: int) -> tuple:
    """Re-sample CPU across surviving pinned members before signal escalation.

    Returns (ok, alive_pids, reason). Fails closed on unreadable members or busy CPU.
    """
    snap1 = {}
    for pid, sk in tree_start_keys.items():
        st = classify_member_state(pid, sk, euid)
        if is_original_process_dead(st):
            continue
        if st != "alive_same":
            return (False, [], f"unexpected_member_state:{pid}:{st}")
        info = get_proc_info(pid)
        if not info or info[0] != euid or info[2] != sk:
            return (False, [], f"member_changed:{pid}")
        snap1[pid] = info[4]

    if not snap1:
        return (True, [], "ok")

    time.sleep(CPU_SAMPLE_SECONDS)

    total_cpu_delta_ns = 0
    still_alive = []
    for pid, cpu1 in snap1.items():
        sk = tree_start_keys[pid]
        st = classify_member_state(pid, sk, euid)
        if is_original_process_dead(st):
            continue
        if st != "alive_same":
            return (False, [], f"uninspectable_member:{pid}")
        info = get_proc_info(pid)
        if not info or info[0] != euid or info[2] != sk:
            return (False, [], f"member_changed:{pid}")
        if info[4] > cpu1:
            total_cpu_delta_ns += info[4] - cpu1
        still_alive.append(pid)

    if total_cpu_delta_ns >= CPU_IDLE_DELTA_NS:
        return (False, [], "members_busy_cpu")

    return (True, still_alive, "ok")


def _verify_linux_closed_listener_idle(
    sock_path: str,
    broker_pid: int,
    allowed_peer_pids: set,
    timeout: float = DEFAULT_RPC_TIMEOUT_SECONDS,
    retired_reaper_inos=None,
) -> str:
    """Post-ACK Linux check when the broker already closed its listener: verify zero external sockets remain."""
    ss_bin = shutil.which("ss")
    if not ss_bin:
        return "unknown"
    deadline = time.monotonic() + max(0.05, float(timeout))
    try:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return "unknown"
        listen_out = subprocess.check_output(
            [ss_bin, "-xp", "state", "listening"], stderr=subprocess.DEVNULL, timeout=rem
        ).decode("utf-8", errors="surrogateescape")
        rem = deadline - time.monotonic()
        if rem <= 0:
            return "unknown"
        conn_out = subprocess.check_output(
            [ss_bin, "-xp", "state", "connected"], stderr=subprocess.DEVNULL, timeout=rem
        ).decode("utf-8", errors="surrogateescape")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return "unknown"
    esc_sock = re.escape(sock_path)
    pid_extract_re = re.compile(r"\bpid=(\d+)(?:,|\))")
    listen_sock_re = re.compile(
        rf"^\S+\s+\d+\s+\d+\s+{esc_sock}\s+\d+\s+\S+\s+\d+(?:\s+users:\(.*\))?\s*$"
    )
    conn_local_re = re.compile(
        rf"^\S+\s+\S+\s+\d+\s+\d+\s+{esc_sock}\s+(?P<lino>\d+)\s+(?P<peer>\S+)\s+(?P<pino>\d+)(?:\s+(?P<proc>users:\(.*\)))?\s*$"
    )
    conn_peer_re = re.compile(rf"^\S+\s+\S+\s+\d+\s+\d+\s+.+?\s+\d+\s+{esc_sock}\s+\d+(?:\s+users:\(.*\))?\s*$")
    for line in listen_out.splitlines():
        if line and not line.startswith("Netid") and listen_sock_re.match(line):
            return "unknown"
    retired_inos = set(retired_reaper_inos) if retired_reaper_inos else set()
    seen_retired_inos = set()
    for line in conn_out.splitlines():
        if not line or line.startswith("Netid"):
            continue
        lm = conn_local_re.match(line)
        if lm:
            lino = int(lm.group("lino"))
            pino = int(lm.group("pino"))
            holders = {int(x) for x in pid_extract_re.findall(lm.group("proc") or "")}
            if lino in retired_inos and lm.group("peer") == "*" and pino == 0 and holders == {broker_pid}:
                seen_retired_inos.add(lino)
                continue
            return "busy"
        if conn_peer_re.match(line):
            return "busy"
    return _verify_linux_broker_socket_fds(
        broker_pid,
        set(),
        conn_out,
        allowed_peer_pids,
        allowed_extra_broker_inodes=seen_retired_inos,
    )


def verify_escalation_preconditions(
    broker_pid: int,
    b_sk,
    tree_start_keys: dict,
    sock_path,
    euid: int,
    pinned_records=None,
    argv=None,
    orig_sock_id=None,
    retired_reaper_inos=None,
    allowed_app_server_pids=None,
) -> tuple:
    """Re-verify CPU idleness and all safety invariants before each Linux pidfd escalation."""
    cpu_ok, alive_members, cpu_reason = sample_surviving_members_idle(tree_start_keys, euid)
    if not cpu_ok:
        return (False, cpu_reason)

    edges, incomplete = list_all_process_edges()
    if incomplete:
        return (False, "incomplete_proc_visibility")
    claude_blocked, claude_reason = has_live_claude_session(euid, edges)
    if claude_blocked:
        return (False, claude_reason)

    for member_pid in alive_members:
        for k_pid, k_uid in get_all_descendants(member_pid, edges):
            if k_uid != euid:
                return (False, f"foreign_descendant:{k_pid}")
            if k_pid not in tree_start_keys:
                return (False, f"new_descendant:{k_pid}")
            st = classify_member_state(k_pid, tree_start_keys[k_pid], euid)
            if st not in ("alive_same", "gone"):
                return (False, f"reused_or_unknown_descendant:{k_pid}:{st}")

    codex_blocked, codex_reason = has_protected_codex_descendant(
        broker_pid,
        alive_members,
        edges=edges,
        allowed_app_server_pids=allowed_app_server_pids,
    )
    if codex_blocked:
        return (False, codex_reason)

    if pinned_records:
        for item in pinned_records:
            bj_path = item[0]
            live_safe, live_reason = _live_path_safe_to_clear_intent(bj_path, broker_pid, euid)
            if not live_safe:
                return (False, f"live_broker_json:{bj_path}:{live_reason}")

    broker_state = classify_member_state(broker_pid, b_sk, euid)
    if broker_state != "reused":
        pgid_ok, pgid_surv, pgid_reason = list_pgid_survivors(broker_pid, euid, set(alive_members))
        if not pgid_ok:
            return (False, pgid_reason)
        if pgid_surv:
            return (False, f"new_pgid_member:{pgid_surv[0]}")
    if not is_original_process_dead(broker_state):
        if broker_state != "alive_same":
            return (False, f"broker_state:{broker_state}")
        if argv is not None:
            pidf_ok, pidf_reason = _verify_pid_file_safe(argv, pinned_records or [], broker_pid, euid)
            if not pidf_ok:
                return (False, f"pid_file:{pidf_reason}")
        sock_missing = False
        if orig_sock_id is not None and sock_path:
            sock_dir_ok, sock_dir_reason = _verify_non_replaceable_dir_chain(os.path.dirname(sock_path), euid)
            if not sock_dir_ok:
                return (False, f"socket_dir:{sock_dir_reason}")
            try:
                st_esc = os.lstat(sock_path)
            except FileNotFoundError:
                st_esc = None
                sock_missing = True
            except OSError as exc:
                return (False, f"socket_stat_failed:{exc}")
            if st_esc is not None and (
                not stat.S_ISSOCK(st_esc.st_mode)
                or st_esc.st_uid != euid
                or (st_esc.st_dev, st_esc.st_ino) != orig_sock_id
            ):
                return (False, "socket_replaced_before_signal")
        if sock_missing and sock_path:
            sock_state = _verify_linux_closed_listener_idle(
                sock_path, broker_pid, set(alive_members), retired_reaper_inos=retired_reaper_inos
            )
        else:
            sock_state = check_socket_idle(
                sock_path,
                broker_pid,
                euid,
                tree_pids=set(alive_members),
                retired_reaper_inos=retired_reaper_inos,
            )
            if sock_state == "unknown" and orig_sock_id is not None and sock_path:
                sock_state = _verify_linux_closed_listener_idle(
                    sock_path, broker_pid, set(alive_members), retired_reaper_inos=retired_reaper_inos
                )
        if sock_state != "idle":
            return (False, f"socket_state:{sock_state}")

    return (True, "ok")


def escalate_pinned_tree(
    pidfds: dict,
    broker_pid: int,
    b_sk,
    tree_start_keys: dict,
    sock_path,
    euid: int,
    grace_seconds: float,
    pinned_records=None,
    argv=None,
    orig_sock_id=None,
    retired_reaper_inos=None,
    allowed_app_server_pids=None,
) -> tuple:
    """Escalate stubborn Linux broker tree via pinned pidfds only (SIGTERM then SIGKILL)."""
    if platform.system() != "Linux" or not hasattr(signal, "pidfd_send_signal"):
        return (False, "pidfd_send_signal_unsupported")

    for sig_name, sig_num, wait_sec in (
        ("SIGTERM", signal.SIGTERM, grace_seconds),
        ("SIGKILL", signal.SIGKILL, min(grace_seconds, 2.0)),
    ):
        ok, reason = verify_escalation_preconditions(
            broker_pid,
            b_sk,
            tree_start_keys,
            sock_path,
            euid,
            pinned_records=pinned_records,
            argv=argv,
            orig_sock_id=orig_sock_id,
            retired_reaper_inos=retired_reaper_inos,
            allowed_app_server_pids=allowed_app_server_pids,
        )
        if not ok:
            return (False, f"abort_before_{sig_name}:{reason}")
        for pid, sk in tree_start_keys.items():
            st = classify_member_state(pid, sk, euid)
            if is_original_process_dead(st):
                continue
            if st != "alive_same":
                return (False, f"abort_before_{sig_name}:uninspectable_member:{pid}")
            fd = pidfds.get(pid)
            if fd is None:
                return (False, f"unpinned_member:{pid}")
            try:
                signal.pidfd_send_signal(fd, sig_num)
            except ProcessLookupError:
                continue
            except OSError as exc:
                return (False, f"{sig_name}_failed:{pid}:{exc}")
        remaining = wait_for_tree_exit(tree_start_keys, euid, wait_sec)
        if not remaining:
            return (True, f"exited_after_{sig_name}")

    return (False, "still_alive_after_SIGKILL")


def _json_num_equals_pid(val, broker_pid: int) -> bool:
    """Match JavaScript JSON number semantics so 4242, 4242.0, and 4.242e3 all equal broker_pid."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    if isinstance(val, float) and not math.isfinite(val):
        return False
    return val == broker_pid


_BROKER_CLEANUP_PATH_KEYS = ("pidFile", "logFile", "sessionDir")


def _extract_cleanup_paths_from_bytes(raw_bytes) -> dict:
    """Extract non-empty cleanup path fields (pidFile, logFile, sessionDir) from original broker.json bytes."""
    if not isinstance(raw_bytes, bytes):
        return {}
    try:
        obj = _strict_json_loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return {}
    if not isinstance(obj, dict):
        return {}
    out = {}
    for k in _BROKER_CLEANUP_PATH_KEYS:
        v = obj.get(k)
        if isinstance(v, str) and v:
            out[k] = v
    return out


def _live_path_safe_to_clear_intent(
    bj_path: str,
    broker_pid: int,
    euid: int,
    retired_endpoint=None,
    retired_cleanup_paths=None,
    sync_for_clear: bool = False,
    ws_fd=None,
) -> tuple:
    """Verify the live pathname does not still contain broker_pid (or retired endpoint/cleanup paths).

    When sync_for_clear=True, durably syncs the workspace directory (and safe replacement file if
    present) so a power loss cannot roll back the unlink/replace after journal removal.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        if ws_fd is not None:
            fd = os.open(os.path.basename(bj_path), flags, dir_fd=ws_fd)
        else:
            fd = os.open(bj_path, flags)
    except (FileNotFoundError, NotADirectoryError):
        if sync_for_clear:
            try:
                if ws_fd is not None:
                    _durable_fsync(ws_fd)
                else:
                    _fsync_dir(os.path.dirname(bj_path))
            except OSError as exc:
                return (False, f"workspace_dir_sync_failed:{exc}")
        return (True, "missing")
    except OSError as exc:
        if getattr(exc, "errno", None) in (errno.ELOOP, getattr(os, "ELOOP", 40)):
            return (False, "replacement_unverifiable:non_regular")
        return (False, f"replacement_unverifiable:read_error:{exc}")
    try:
        live_status, live_data, _ = _inspect_regular_json_from_fd(fd, euid)
        if live_status != "ok" or not isinstance(live_data, dict):
            return (False, f"replacement_unverifiable:{live_status}")
        if _json_num_equals_pid(live_data.get("pid"), broker_pid):
            return (False, f"replacement_still_names_dead_pid:{broker_pid}")
        if retired_endpoint is not None and live_data.get("endpoint") == retired_endpoint:
            return (False, f"replacement_still_names_old_endpoint:{retired_endpoint}")
        if retired_cleanup_paths:
            for k, orig_val in retired_cleanup_paths.items():
                live_val = live_data.get(k)
                if (
                    isinstance(live_val, str)
                    and live_val
                    and (live_val == orig_val or os.path.normpath(live_val) == os.path.normpath(orig_val))
                ):
                    return (False, f"replacement_still_names_old_{k}:{orig_val}")
        if sync_for_clear:
            try:
                _durable_fsync(fd)
                if ws_fd is not None:
                    _durable_fsync(ws_fd)
                else:
                    _fsync_dir(os.path.dirname(bj_path))
            except OSError as exc:
                return (False, f"replacement_sync_failed:{exc}")
        return (True, "ok")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _retire_pinned_records(
    pinned_records: list,
    broker_pid: int,
    b_sk,
    endpoint: str,
    euid: int,
    clear_endpoint: bool = True,
    ctx=None,
) -> tuple:
    """Retire all pinned broker.json records. Returns (all_ok, touched_keys, summary_str)."""
    if not pinned_records:
        return (True, set(), "none")
    if ctx is None:
        ctx = get_process_namespace_context()
    ctx_key = json.dumps(ctx, sort_keys=True, separators=(",", ":"))
    sk_norm = _deserialize_start_key(_serialize_start_key(b_sk))
    statuses = []
    touched_keys = set()
    all_ok = True
    for item in pinned_records:
        bj_path, fd, orig_dev, orig_ino = item[:4]
        rec_obj = item[4] if len(item) >= 5 else None
        orig_bytes = item[5] if len(item) >= 6 else None
        phase1_bytes = item[6] if len(item) >= 7 else None
        phase2_bytes = item[7] if len(item) >= 8 else None
        if clear_endpoint:
            expected_sources = (
                tuple(b for b in (orig_bytes, phase1_bytes, phase2_bytes) if isinstance(b, bytes)) or None
            )
        else:
            expected_sources = (
                tuple(b for b in (orig_bytes, phase1_bytes) if isinstance(b, bytes)) or None
            )
        st_res = retire_pinned_broker_json_fd(
            fd,
            orig_dev,
            orig_ino,
            broker_pid,
            endpoint,
            euid,
            recovery_obj=rec_obj,
            clear_endpoint=clear_endpoint,
            expected_source_bytes=expected_sources,
        )
        if st_res in ("retired", "replaced_skipped"):
            if clear_endpoint:
                # Re-verify the live pathname (and sync directory/file) before clearing journal intent
                # so an atomic replacement carrying the dead broker's PID, endpoint, or cleanup paths is never lost.
                live_safe, live_reason = _live_path_safe_to_clear_intent(
                    bj_path,
                    broker_pid,
                    euid,
                    retired_endpoint=endpoint,
                    retired_cleanup_paths=_extract_cleanup_paths_from_bytes(orig_bytes),
                    sync_for_clear=True,
                )
                if not live_safe:
                    all_ok = False
                    statuses.append(f"{bj_path}:{live_reason}")
                    continue
                touched_keys.add((broker_pid, sk_norm, endpoint, bj_path, orig_dev, orig_ino, ctx_key))
            elif st_res == "retired":
                touched_keys.add((broker_pid, sk_norm, endpoint, bj_path, orig_dev, orig_ino, ctx_key))
            label = f"{os.path.basename(os.path.dirname(bj_path))}:{st_res}"
            if clear_endpoint and st_res == "retired" and len(item) >= 6 and isinstance(item[5], bytes):
                try:
                    orig_meta = _strict_json_loads(item[5].decode("utf-8"))
                except (ValueError, UnicodeDecodeError, RecursionError):
                    orig_meta = None
                if isinstance(orig_meta, dict):
                    leftover = [
                        orig_meta[k]
                        for k in ("logFile", "sessionDir")
                        if isinstance(orig_meta.get(k), str) and orig_meta[k] and os.path.lexists(orig_meta[k])
                    ]
                    if leftover:
                        label = f"{label}(leftover_cleanup={','.join(leftover)})"
            statuses.append(label)
        else:
            if not clear_endpoint and st_res == "retire_write_failed":
                # A write or fsync may have mutated the file; retain journal intent for reconciliation.
                touched_keys.add((broker_pid, sk_norm, endpoint, bj_path, orig_dev, orig_ino, ctx_key))
            all_ok = False
            statuses.append(f"{bj_path}:{st_res}")
    return (all_ok, touched_keys, ",".join(statuses))


_KNOWN_BROKER_SERVE_OPTS = frozenset({"endpoint", "cwd", "pid-file"})


def _parse_broker_serve_options(argv: list) -> tuple:
    """Parse broker `serve` options in a single pass mirroring app-server-broker.mjs token consumption.

    Accepts only the broker's three value options (--endpoint, --cwd, --pid-file) and rejects
    single-dash spellings, duplicate/unknown options, ambiguous inline values containing '=',
    bare positionals, or dangling flags. Returns (ok, opts_dict, reason).
    """
    if "serve" not in argv:
        return (False, {}, "missing_serve_subcommand")
    i = argv.index("serve") + 1
    opts = {}
    while i < len(argv):
        tok = argv[i]
        if not tok.startswith("--") or tok == "--":
            return (False, {}, f"noncanonical_flag:{tok}")
        body = tok[2:]
        if "=" in body:
            name, val = body.split("=", 1)
            if "=" in val:
                # JS parseArgs uses split("=", 2) which discards text after a second '='.
                return (False, {}, f"ambiguous_inline_value:{tok}")
            i += 1
        else:
            name = body
            if i + 1 >= len(argv):
                return (False, {}, f"dangling_flag:{tok}")
            val = argv[i + 1]
            i += 2
        if name not in _KNOWN_BROKER_SERVE_OPTS:
            return (False, {}, f"unknown_flag:--{name}")
        if name in opts:
            return (False, {}, f"duplicate_flag:--{name}")
        opts[name] = val
    return (True, opts, "ok")


def _verify_pid_file_safe(argv: list, pinned_records: list, broker_pid: int, euid: int) -> tuple:
    """Verify the broker's --pid-file target and parent chain before shutdown so broker unlink() is safe."""
    ok_opts, opts, opt_reason = _parse_broker_serve_options(argv)
    if not ok_opts:
        return (False, f"ambiguous_broker_argv:{opt_reason}")
    pid_file = opts.get("pid-file")
    if not pid_file:
        return (True, "none")
    if "\x00" in pid_file or not pid_file.startswith("/"):
        return (False, "invalid_pid_file_path")
    norm_pid_file = os.path.normpath(pid_file)
    if norm_pid_file != pid_file:
        return (False, f"noncanonical_pid_file_path:{pid_file}")
    dir_ok, dir_reason = _verify_non_replaceable_dir_chain(os.path.dirname(norm_pid_file), euid)
    if not dir_ok:
        return (False, f"pid_file_dir:{dir_reason}")
    for item in pinned_records:
        rec_pf = None
        rec_obj = item[4] if len(item) >= 5 and isinstance(item[4], dict) else None
        if rec_obj and isinstance(rec_obj.get("pidFile"), str) and rec_obj.get("pidFile"):
            rec_pf = rec_obj.get("pidFile")
        elif len(item) >= 6 and isinstance(item[5], bytes):
            try:
                orig_obj = _strict_json_loads(item[5].decode("utf-8"))
                if isinstance(orig_obj, dict) and isinstance(orig_obj.get("pidFile"), str) and orig_obj.get("pidFile"):
                    rec_pf = orig_obj.get("pidFile")
            except (ValueError, UnicodeDecodeError, RecursionError):
                return (False, f"pid_file_unverifiable_origin:{pid_file}")
        if rec_pf is not None:
            if "\x00" in rec_pf or not rec_pf.startswith("/") or os.path.normpath(rec_pf) != norm_pid_file:
                return (False, f"pid_file_mismatch:{pid_file}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(norm_pid_file, flags)
    except FileNotFoundError:
        return (True, "missing")
    except OSError as exc:
        return (False, f"pid_file_open_failed:{exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != euid:
            return (False, "pid_file_non_regular_or_foreign")
        if st.st_size > 64:
            return (False, "pid_file_too_large")
        raw = os.read(fd, 65).decode("ascii", errors="strict").strip()
        if not raw.isdigit() or int(raw) != broker_pid:
            return (False, "pid_file_pid_mismatch")
        return (True, "ok")
    except (OSError, ValueError):
        return (False, "pid_file_unreadable")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _verify_live_paths_neutralized(pinned_records: list, expected_endpoint: str, euid: int) -> tuple:
    """Re-open each live pathname with O_NOFOLLOW and verify it matches the pinned Phase-1 neutralized image."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for item in pinned_records:
        bj_path, _, orig_dev, orig_ino = item[:4]
        expected_p1_bytes = item[6] if len(item) >= 7 and isinstance(item[6], bytes) else None
        try:
            fd = os.open(bj_path, flags)
        except OSError as exc:
            return (False, f"live_broker_json_open_failed:{bj_path}:{exc}")
        try:
            status, data, st, raw_bytes = _inspect_regular_json_bytes_from_fd(fd, euid)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        if status != "ok" or data is None or st is None or raw_bytes is None:
            return (False, f"live_broker_json_invalid:{bj_path}:{status}")
        if (st.st_dev, st.st_ino) != (orig_dev, orig_ino):
            return (False, f"live_broker_json_inode_replaced:{bj_path}")
        if data.get("pid") is not None or data.get("endpoint") != expected_endpoint:
            return (False, f"live_broker_json_not_neutralized:{bj_path}")
        if expected_p1_bytes is not None and raw_bytes != expected_p1_bytes:
            return (False, f"live_broker_json_bytes_changed:{bj_path}")
        # Durably sync the workspace directory before authorizing RPC so any prior rename
        # placing this Phase-1 inode at bj_path survives power loss.
        try:
            _fsync_dir(os.path.dirname(bj_path))
        except OSError as exc:
            return (False, f"live_broker_json_dir_sync_failed:{bj_path}:{exc}")
    return (True, "ok")


def _get_process_pgid(pid: int):
    """Return process group ID for pid, or None if unavailable or unreadable."""
    getpgid = getattr(os, "getpgid", None)
    if getpgid is None:
        return None
    try:
        return getpgid(pid)
    except OSError:
        return None


def list_pgid_survivors(target_pgid: int, euid: int, tracked_pids: set) -> tuple:
    """Return (ok, survivors, reason) for live non-zombie PIDs in target_pgid (any UID; never signals)."""
    survivors = []
    try:
        edges, incomplete = list_all_process_edges()
    except RuntimeError as exc:
        return (False, [], f"pgid_scan_failed:{exc}")
    if incomplete:
        return (False, [], "pgid_scan_incomplete")
    for pid, _, _ in edges:
        if pid in tracked_pids:
            continue
        try:
            if os.getpgid(pid) == target_pgid and not is_zombie(pid):
                survivors.append(pid)
        except ProcessLookupError:
            continue
        except OSError as exc:
            return (False, [], f"pgid_check_failed:{pid}:{exc}")
    return (True, survivors, "ok")


def _has_host_wide_pid_visibility() -> tuple:
    """Verify the process table covers the full host so the live-Claude veto cannot miss host sessions."""
    system = platform.system()
    if system == "Darwin":
        return (True, "ok")
    if system == "Linux":
        if linux_proc_is_restricted():
            return (False, "linux_proc_restricted")
        ns_ok, ns_reason = _linux_proc_matches_caller_pid_ns()
        if not ns_ok:
            return (False, ns_reason)
        try:
            pid_ns = os.readlink("/proc/self/ns/pid")
        except OSError as exc:
            return (False, f"pid_ns_unreadable:{exc}")
        if pid_ns != f"pid:[{LINUX_INIT_PID_NS_INO}]":
            return (False, f"private_pid_namespace:{pid_ns}")
        return (True, "ok")
    return (False, f"unsupported_platform:{system}")


def apply_shutdown_candidate(
    broker_pid: int,
    b_sk,
    argv: list,
    endpoint: str,
    sock_path,
    tree_start_keys: dict,
    euid: int,
    force_kill: bool,
    grace_seconds: float,
) -> tuple:
    """Execute opt-in verified shutdown + two-phase safe broker.json retirement for one idle broker."""
    vis_ok, vis_reason = _has_host_wide_pid_visibility()
    if not vis_ok:
        return (False, f"skip_pid_visibility:{vis_reason}")
    if not sock_path or not _is_valid_broker_endpoint(endpoint):
        return (False, "invalid_or_noncanonical_endpoint")
    self_pid = os.getpid()
    if self_pid == broker_pid or (isinstance(tree_start_keys, dict) and self_pid in tree_start_keys):
        return (False, f"skip_reaper_in_target_tree:{self_pid}")
    broker_pgid = _get_process_pgid(broker_pid)
    if broker_pgid != broker_pid:
        return (False, f"skip_broker_not_pgid_leader:{broker_pgid}")
    bj_ok, pinned_bj, bj_err = discover_and_pin_broker_json(broker_pid, endpoint, argv, euid, b_sk=b_sk)
    if not bj_ok:
        return (False, f"skip_broker_json_discovery:{bj_err}")

    orig_sock_id = None
    orig_sock_dir_id = None
    if sock_path:
        try:
            s_st = os.lstat(sock_path)
            if stat.S_ISSOCK(s_st.st_mode) and s_st.st_uid == euid:
                orig_sock_id = (s_st.st_dev, s_st.st_ino)
        except OSError:
            orig_sock_id = None
        if orig_sock_id is None:
            close_pinned_broker_json(pinned_bj)
            return (False, "skip_unverifiable_socket_id")
        if os.name == "posix":
            try:
                sd_st = os.stat(os.path.dirname(sock_path))
                if stat.S_ISDIR(sd_st.st_mode):
                    orig_sock_dir_id = (sd_st.st_dev, sd_st.st_ino)
            except OSError:
                orig_sock_dir_id = None
            if orig_sock_dir_id is None:
                close_pinned_broker_json(pinned_bj)
                return (False, "skip_unverifiable_socket_dir_id")

    pidfds = {}
    added_pending_keys = set()
    verified_sock = None
    try:
        if force_kill:
            pidfds, pin_reason = pin_tree_pidfds(tree_start_keys, euid)
            if pidfds is None:
                return (False, f"skip_pin_failed:{pin_reason}")

        # Persist retirement intent BEFORE the final idle/session/socket checks so no blocking
        # journal lock can interleave between those checks and sending broker/shutdown.
        # Capture the namespace context once and reuse it across all key ops for this candidate.
        run_ctx = get_process_namespace_context()
        persisted, added_pending_keys, persist_reason = record_pending_retirements(
            pinned_bj,
            broker_pid,
            b_sk,
            endpoint,
            euid,
            orig_sock_id=orig_sock_id,
            orig_sock_dir_id=orig_sock_dir_id,
            ctx=run_ctx,
            tree_start_keys=tree_start_keys,
        )
        if not persisted:
            return (False, f"skip_pending_journal:{persist_reason}")

        # Final idle sample AFTER state discovery, pidfd pinning, and durable intent persistence.
        idle_state, idle_keys, edges_now = sample_tree_idle(broker_pid, b_sk, euid)
        if idle_state != "idle":
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_tree_{idle_state}")
        if idle_keys != tree_start_keys:
            remove_pending_retirements(added_pending_keys, euid)
            return (False, "skip_tree_changed")
        claude_blocked, claude_reason = has_live_claude_session(euid, edges_now)
        if claude_blocked:
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_{claude_reason}")
        codex_blocked, codex_reason = has_protected_codex_descendant(
            broker_pid, tree_start_keys.keys(), edges=edges_now
        )
        if codex_blocked:
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_{codex_reason}")
        sock_state = check_socket_idle(sock_path, broker_pid, euid, tree_pids=set(tree_start_keys.keys()))
        if sock_state != "idle":
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_socket_{sock_state}")

        # Veto BEFORE neutralizing broker.json if any untracked process already lives in the broker's
        # process group (e.g. a reparented worker whose parent exited before our tree snapshot).
        pre_pgid_ok, pre_pgid_surv, pre_pgid_reason = list_pgid_survivors(
            broker_pid, euid, set(tree_start_keys.keys())
        )
        if not pre_pgid_ok:
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_pre_phase1_{pre_pgid_reason}")
        if pre_pgid_surv:
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_pre_phase1_untracked_pgid_members:{pre_pgid_surv}")

        # Validate --pid-file and socket parent directory chain BEFORE mutating broker.json so an
        # existing mismatch or replaceable directory causes a side-effect-free refusal.
        pre_pidf_ok, pre_pidf_reason = _verify_pid_file_safe(argv, pinned_bj, broker_pid, euid)
        if not pre_pidf_ok:
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_pre_phase1_pid_file:{pre_pidf_reason}")
        pre_sdir_ok, pre_sdir_reason = _verify_non_replaceable_dir_chain(os.path.dirname(sock_path), euid)
        if not pre_sdir_ok:
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_pre_phase1_socket_dir:{pre_sdir_reason}")

        # Connect and verify peer identity BEFORE mutating the live broker's broker.json so
        # connect errors (e.g. EACCES) or peer mismatches never strip a live broker's PID.
        # Keep the RPC ACK timeout independent of --grace-seconds (which bounds exit waits only).
        rpc_timeout = DEFAULT_RPC_TIMEOUT_SECONDS
        verified_sock, conn_reason = connect_and_verify_broker_socket(
            sock_path, broker_pid, b_sk, euid, timeout=rpc_timeout
        )
        if verified_sock is None:
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"rpc_failed:{conn_reason}")

        # Verify connected-socket correlation BEFORE mutating broker.json in Phase 1 so an
        # uncorrelated/busy socket never strips a live broker's PID. Retry once briefly on
        # 'unknown' in case the broker event loop has not yet accepted our fresh connection.
        pre_conn_sock = check_socket_idle(
            sock_path,
            broker_pid,
            euid,
            tree_pids=set(tree_start_keys.keys()),
            reaper_sock=verified_sock,
        )
        if pre_conn_sock == "unknown":
            time.sleep(0.05)
            pre_conn_sock = check_socket_idle(
                sock_path,
                broker_pid,
                euid,
                tree_pids=set(tree_start_keys.keys()),
                reaper_sock=verified_sock,
            )
        if pre_conn_sock != "idle":
            remove_pending_retirements(added_pending_keys, euid)
            return (False, f"skip_pre_phase1_connected_socket_{pre_conn_sock}")

        # Phase 1: durably neutralize stored pid -> null BEFORE sending broker/shutdown,
        # retaining endpoint and cleanup paths so no stale PID can ever survive interruption.
        pre_ok, phase1_modified_keys, pre_summary = _retire_pinned_records(
            pinned_bj, broker_pid, b_sk, endpoint, euid, clear_endpoint=False, ctx=run_ctx
        )
        if not pre_ok:
            # Remove intent ONLY for records known untouched; keep modified records for reconciliation.
            remove_pending_retirements(added_pending_keys - phase1_modified_keys, euid)
            return (False, f"skip_pre_shutdown_pid_neutralize_failed:{pre_summary}")

        # Re-sample full tree CPU idleness, protected-Codex, Claude-session, live-pathname, and
        # socket-client checks AFTER Phase 1 fsync writes and immediately before broker/shutdown.
        post_idle_state, post_idle_keys, post_edges = sample_tree_idle(broker_pid, b_sk, euid)
        if post_idle_state != "idle":
            return (False, f"skip_post_phase1_tree:{post_idle_state}")
        if post_idle_keys != tree_start_keys:
            return (False, "skip_post_phase1_tree:changed")
        claude_blocked, claude_reason = has_live_claude_session(euid, post_edges)
        if claude_blocked:
            return (False, f"skip_post_phase1_{claude_reason}")
        post_app_server_pids = set()
        codex_blocked, codex_reason = has_protected_codex_descendant(
            broker_pid,
            tree_start_keys.keys(),
            edges=post_edges,
            out_app_server_pids=post_app_server_pids,
        )
        if codex_blocked:
            return (False, f"skip_post_phase1_{codex_reason}")
        pre_rpc_pgid = _get_process_pgid(broker_pid)
        if pre_rpc_pgid != broker_pid:
            return (False, f"skip_pre_rpc_not_pgid_leader:{pre_rpc_pgid}")
        post_pgid_ok, post_pgid_surv, post_pgid_reason = list_pgid_survivors(
            broker_pid, euid, set(tree_start_keys.keys())
        )
        if not post_pgid_ok:
            return (False, f"skip_pre_rpc_{post_pgid_reason}")
        if post_pgid_surv:
            return (False, f"skip_pre_rpc_untracked_pgid_members:{post_pgid_surv}")
        # Single fresh socket check right after post-Phase-1 tree/session checks (never retry in
        # isolation with stale tree/session snapshots).
        reaper_broker_inos = set()
        post_sock_state = check_socket_idle(
            sock_path,
            broker_pid,
            euid,
            tree_pids=set(tree_start_keys.keys()),
            reaper_sock=verified_sock,
            timeout=DEFAULT_RPC_TIMEOUT_SECONDS,
            out_reaper_broker_inos=reaper_broker_inos,
        )
        if post_sock_state != "idle":
            return (False, f"skip_post_phase1_socket_{post_sock_state}")
        # Recheck neutralized broker.json live pathnames, live socket inode, and --pid-file target
        # AFTER the slow socket inventory and immediately before sending broker/shutdown.
        live_ok, live_reason = _verify_live_paths_neutralized(pinned_bj, endpoint, euid)
        if not live_ok:
            return (False, f"skip_pre_rpc_path_check:{live_reason}")
        pidf_ok, pidf_reason = _verify_pid_file_safe(argv, pinned_bj, broker_pid, euid)
        if not pidf_ok:
            return (False, f"skip_pre_rpc_pid_file:{pidf_reason}")
        sdir_ok, sdir_reason = _verify_non_replaceable_dir_chain(os.path.dirname(sock_path), euid)
        if not sdir_ok:
            return (False, f"skip_pre_rpc_socket_dir:{sdir_reason}")
        try:
            st_pre_rpc = os.lstat(sock_path)
        except OSError:
            return (False, "skip_pre_rpc_socket_missing")
        if (
            not stat.S_ISSOCK(st_pre_rpc.st_mode)
            or st_pre_rpc.st_uid != euid
            or (st_pre_rpc.st_dev, st_pre_rpc.st_ino) != orig_sock_id
        ):
            return (False, "skip_pre_rpc_socket_replaced")

        acked, delivered_possibly, rpc_reason = send_shutdown_on_verified_socket(
            verified_sock, timeout=rpc_timeout
        )
        try:
            verified_sock.close()
        except OSError:
            pass
        verified_sock = None
        if not acked:
            if not delivered_possibly:
                # Keep intent for records already modified by Phase 1 so Phase 2 can finalize them later.
                remove_pending_retirements(added_pending_keys - phase1_modified_keys, euid)
                return (False, f"rpc_failed:{rpc_reason}")
            # Shutdown bytes may have been delivered; escalation remains forbidden,
            # but still finalize broker.json if the broker exits and its socket is gone.
            unacked_remaining = wait_for_tree_exit(tree_start_keys, euid, grace_seconds)
            broker_state = classify_member_state(broker_pid, b_sk, euid)
            surv_note = f" surviving_pids={unacked_remaining}" if unacked_remaining else ""
            if is_original_process_dead(broker_state):
                s_dev, s_ino = orig_sock_id if orig_sock_id else (None, None)
                sd_dev, sd_ino = orig_sock_dir_id if orig_sock_dir_id else (None, None)
                sock_ok, sock_reason = _original_socket_still_present(
                    endpoint, s_dev, s_ino, euid, orig_sock_dir_dev=sd_dev, orig_sock_dir_ino=sd_ino
                )
                clear_refs_unacked = _should_clear_broker_refs(sock_ok, sock_reason)
                if clear_refs_unacked:
                    _, cleared, bj_summary = _retire_pinned_records(
                        pinned_bj, broker_pid, b_sk, endpoint, euid, clear_endpoint=True, ctx=run_ctx
                    )
                    if not sock_ok:
                        bj_summary = f"{bj_summary};journal_retained:{sock_reason}"
                    else:
                        if broker_state == "reused":
                            unacked_pgid_ok, unacked_pgid_surv = (True, [])
                        else:
                            unacked_alive = {
                                p
                                for p, sk in tree_start_keys.items()
                                if classify_member_state(p, sk, euid) == "alive_same"
                            }
                            unacked_pgid_ok, unacked_pgid_surv, _ = list_pgid_survivors(
                                broker_pid, euid, unacked_alive
                            )
                        if cleared and not unacked_remaining and unacked_pgid_ok and not unacked_pgid_surv:
                            remove_pending_retirements(cleared, euid, check_workers=True)
                else:
                    bj_summary = f"endpoint_kept:{sock_reason}"
                return (False, f"rpc_unacked_broker_dead:{rpc_reason}{surv_note} broker_json={bj_summary}")
            return (False, f"rpc_failed:{rpc_reason}{surv_note} broker_state={broker_state} broker_json=pending")

        remaining = wait_for_tree_exit(tree_start_keys, euid, grace_seconds)
        exit_mode = "rpc_graceful"
        tree_ok = True
        tree_err = ""
        if remaining:
            if not force_kill:
                tree_ok = False
                tree_err = f"still_alive_after_rpc:pids={remaining}"
            else:
                esc_ok, esc_reason = escalate_pinned_tree(
                    pidfds,
                    broker_pid,
                    b_sk,
                    tree_start_keys,
                    sock_path,
                    euid,
                    grace_seconds,
                    pinned_records=pinned_bj,
                    argv=argv,
                    orig_sock_id=orig_sock_id,
                    retired_reaper_inos=reaper_broker_inos,
                    allowed_app_server_pids=post_app_server_pids,
                )
                if esc_ok:
                    exit_mode = esc_reason
                else:
                    tree_ok = False
                    tree_err = f"escalation_failed:{esc_reason}"

        # Phase 2: finalize broker.json (clear endpoint -> null) once original broker is confirmed dead
        # AND its original socket is gone. Never unlink a socket by pathname; if the original socket
        # inode survived forced exit, keep endpoint (with pid: null) and report for cleanup.
        broker_state = classify_member_state(broker_pid, b_sk, euid)
        pgid_ok = False
        pgid_survivors = []
        pgid_reason = "broker_not_confirmed_dead"
        if is_original_process_dead(broker_state):
            if broker_state == "reused":
                pgid_ok, pgid_survivors, pgid_reason = (True, [], "ok")
            else:
                alive_tracked = {
                    p
                    for p, sk in tree_start_keys.items()
                    if classify_member_state(p, sk, euid) == "alive_same"
                }
                pgid_ok, pgid_survivors, pgid_reason = list_pgid_survivors(
                    broker_pid, euid, alive_tracked
                )
            s_dev, s_ino = orig_sock_id if orig_sock_id else (None, None)
            sd_dev, sd_ino = orig_sock_dir_id if orig_sock_dir_id else (None, None)
            sock_ok, sock_reason = _original_socket_still_present(
                endpoint, s_dev, s_ino, euid, orig_sock_dir_dev=sd_dev, orig_sock_dir_ino=sd_ino
            )
            clear_refs_final = _should_clear_broker_refs(sock_ok, sock_reason)
            if clear_refs_final:
                retire_ok, cleared, bj_summary = _retire_pinned_records(
                    pinned_bj, broker_pid, b_sk, endpoint, euid, clear_endpoint=True, ctx=run_ctx
                )
                if not sock_ok:
                    retire_ok = False
                    bj_summary = f"{bj_summary};journal_retained:{sock_reason}"
                else:
                    all_tracked_dead = tree_ok and all(
                        is_original_process_dead(classify_member_state(p, sk, euid))
                        for p, sk in tree_start_keys.items()
                    )
                    if cleared and all_tracked_dead and pgid_ok and not pgid_survivors:
                        rm_ok, rm_err = remove_pending_retirements(cleared, euid, check_workers=True)
                        if not rm_ok:
                            retire_ok = False
                            bj_summary = f"{bj_summary},journal_clear_failed:{rm_err}"
            else:
                retire_ok = False
                bj_summary = f"endpoint_kept:{sock_reason}"
        else:
            retire_ok = False
            bj_summary = f"pending:{broker_state}"

        if not tree_ok:
            return (False, f"{tree_err} broker_json={bj_summary}")
        if not is_original_process_dead(broker_state):
            return (False, f"broker_not_confirmed_dead:{broker_state} broker_json={bj_summary}")
        if not pgid_ok:
            return (False, f"{pgid_reason} broker_json={bj_summary}")
        if pgid_survivors:
            return (False, f"untracked_pgid_survivors:pids={pgid_survivors} broker_json={bj_summary}")
        if not retire_ok:
            return (False, f"{exit_mode} broker_json_retire_failed={bj_summary}")
        return (True, f"{exit_mode} broker_json={bj_summary}")
    finally:
        if verified_sock is not None:
            try:
                verified_sock.close()
            except OSError:
                pass
        close_pidfds(pidfds)
        close_pinned_broker_json(pinned_bj)


def format_age(sec: int) -> str:
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days:
        return f"{days}d{hours:02d}h{mins:02d}m"
    return f"{hours:02d}:{mins:02d}:{secs:02d}"


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Detect or safely shut down idle detached openai-codex app-server-broker.mjs daemons.",
        allow_abbrev=False,
    )
    ap.add_argument(
        "--min-age",
        type=int,
        default=MIN_AGE_SECONDS,
        help="Minimum broker age in seconds before reporting/reaping (default: 14400 = 4h).",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Explicit report-only flag (default behavior; incompatible with --apply).",
    )
    ap.add_argument(
        "--apply",
        action="store_true",
        help="Opt-in shutdown mode (requires --best-effort-shutdown; never enabled in scheduled timers).",
    )
    ap.add_argument(
        "--best-effort-shutdown",
        action="store_true",
        help=(
            "Acknowledge that openai/codex-plugin-cc v1.0.6 broker/shutdown is unconditional and "
            "authorize manual shutdown when zero live Claude Code sessions are running."
        ),
    )
    ap.add_argument(
        "--force-kill",
        action="store_true",
        help="Linux-only: after acknowledged broker/shutdown, escalate stubborn pinned pidfds (SIGTERM -> SIGKILL).",
    )
    ap.add_argument(
        "--grace-seconds",
        type=float,
        default=DEFAULT_GRACE_SECONDS,
        help=f"Seconds to wait for broker tree exit after broker/shutdown (default: {DEFAULT_GRACE_SECONDS}).",
    )
    args = ap.parse_args()

    if args.min_age < 0:
        print("ERROR: --min-age must be >= 0.", file=sys.stderr)
        return 2
    if math.isnan(args.grace_seconds) or math.isinf(args.grace_seconds) or args.grace_seconds <= 0:
        print("ERROR: --grace-seconds must be a finite number > 0.", file=sys.stderr)
        return 2
    if args.apply and args.dry_run:
        print("ERROR: --apply and --dry-run cannot be combined.", file=sys.stderr)
        return 2
    if args.apply and not args.best_effort_shutdown:
        print(
            "ERROR: --apply requires --best-effort-shutdown (openai/codex-plugin-cc v1.0.6 "
            "lacks an atomic shutdown-if-idle RPC; run manually with zero active Claude sessions).",
            file=sys.stderr,
        )
        return 2
    if args.apply and (fcntl is None or not hasattr(fcntl, "flock")):
        print(
            "ERROR: --apply requires POSIX fcntl.flock support to serialize retirement state.",
            file=sys.stderr,
        )
        return 2
    if args.apply:
        vis_ok, vis_reason = _has_host_wide_pid_visibility()
        if not vis_ok:
            print(
                f"ERROR: --apply requires host-wide PID visibility so the live Claude session veto cannot "
                f"miss sessions outside a private PID namespace ({vis_reason}).",
                file=sys.stderr,
            )
            return 2
    if args.best_effort_shutdown and not args.apply:
        print("ERROR: --best-effort-shutdown requires --apply.", file=sys.stderr)
        return 2
    if args.force_kill:
        if not args.apply:
            print("ERROR: --force-kill requires --apply --best-effort-shutdown.", file=sys.stderr)
            return 2
        if platform.system() != "Linux" or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            print(
                "ERROR: --force-kill is Linux-only (requires kernel pidfd_open + pidfd_send_signal; "
                "never signals unpinned PIDs on macOS).",
                file=sys.stderr,
            )
            return 2

    try:
        check_dependencies()
        euid = os.geteuid()
        initial_edges, proc_incomplete = list_all_process_edges()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if proc_incomplete:
        print(
            "ERROR: Incomplete process table visibility (e.g. Linux /proc hidepid>0 or unreadable /proc entries); "
            "aborting fail-closed.",
            file=sys.stderr,
        )
        return 1

    candidates = []
    for pid, ppid, uid in initial_edges:
        if uid != euid or not is_detached(ppid):
            continue
        info = get_proc_info(pid)
        if not info or info[0] != euid or not is_detached(info[1]) or info[3] < args.min_age:
            continue
        exe_path = get_process_exe_path(pid)
        if not exe_path or not _is_node_executable(_exe_basename(exe_path)):
            continue
        argv = get_process_argv(pid)
        if is_broker_argv(argv):
            candidates.append((pid, info[2], info[3], argv))

    now = datetime.datetime.now().isoformat(timespec="seconds")
    mode_tag = "APPLY" if args.apply else "REPORT-ONLY"
    acted = 0
    skipped = 0
    failed = 0

    lock_cm = _exclusive_apply_lock() if args.apply else contextlib.nullcontext()
    try:
        with lock_cm:
            if args.apply:
                rec_retired, rec_pending, rec_errors = reconcile_pending_retirements(euid)
                if rec_retired > 0 or rec_pending > 0:
                    print(
                        f"[{now}] APPLY reconciled {rec_retired} pending broker.json retirement(s) "
                        f"(still_pending={rec_pending})"
                    )
                if rec_errors:
                    print(
                        f"[{now}] APPLY pending broker.json retirement error(s): {'; '.join(rec_errors)}",
                        file=sys.stderr,
                    )
                    failed += len(rec_errors)

            for b_pid, b_sk, b_age, argv in candidates:
                info = get_proc_info(b_pid)
                if not info or info[0] != euid or info[2] != b_sk:
                    continue

                endpoint = extract_argv_flag(argv, "--endpoint") or ""
                sock_path = endpoint[len("unix:") :] if endpoint.startswith("unix:") else None

                tree_state, tree_start_keys, edges_after = sample_tree_idle(b_pid, b_sk, euid)
                if tree_state != "idle":
                    print(f"[{now}] {mode_tag} skip broker PID={b_pid} age={format_age(b_age)} tree_state={tree_state}")
                    skipped += 1
                    continue

                tree_pid_set = set(tree_start_keys.keys())
                codex_blocked, codex_reason = has_protected_codex_descendant(
                    b_pid, tree_pid_set, edges=edges_after
                )
                if codex_blocked:
                    print(f"[{now}] {mode_tag} skip broker PID={b_pid} age={format_age(b_age)} reason={codex_reason}")
                    skipped += 1
                    continue

                sock_state = check_socket_idle(sock_path, b_pid, euid, tree_pids=tree_pid_set)
                if sock_state != "idle":
                    print(f"[{now}] {mode_tag} skip broker PID={b_pid} age={format_age(b_age)} socket_state={sock_state}")
                    skipped += 1
                    continue

                claude_blocked, claude_reason = has_live_claude_session(euid, edges_after)
                if claude_blocked:
                    print(f"[{now}] {mode_tag} skip broker PID={b_pid} age={format_age(b_age)} reason={claude_reason}")
                    skipped += 1
                    continue

                kid_count = max(0, len(tree_start_keys) - 1)
                if not args.apply:
                    print(
                        f"[{now}] REPORT-ONLY idle broker candidate PID={b_pid} "
                        f"age={format_age(b_age)} kids={kid_count} sock={sock_path}"
                    )
                    acted += 1
                    continue

                ok, detail = apply_shutdown_candidate(
                    broker_pid=b_pid,
                    b_sk=b_sk,
                    argv=argv,
                    endpoint=endpoint,
                    sock_path=sock_path,
                    tree_start_keys=tree_start_keys,
                    euid=euid,
                    force_kill=args.force_kill,
                    grace_seconds=args.grace_seconds,
                )
                if ok:
                    print(
                        f"[{now}] APPLY shut down broker PID={b_pid} "
                        f"age={format_age(b_age)} kids={kid_count} sock={sock_path} ({detail})"
                    )
                    acted += 1
                else:
                    print(
                        f"[{now}] APPLY failed/skipped broker PID={b_pid} "
                        f"age={format_age(b_age)} kids={kid_count} sock={sock_path} ({detail})",
                        file=sys.stderr,
                    )
                    failed += 1

            if args.apply:
                rem_pending, prior_boot_paths, rem_errs = count_pending_retirements_for_context(euid)
                if rem_pending > 0:
                    print(
                        f"[{now}] APPLY {rem_pending} pending broker.json retirement(s) remain deferred; "
                        "re-run --apply --best-effort-shutdown when zero Claude Code sessions are active "
                        "and brokers have exited.",
                        file=sys.stderr,
                    )
                    failed += rem_pending
                if prior_boot_paths:
                    print(
                        f"[{now}] APPLY {len(prior_boot_paths)} pending retirement(s) originated from a prior boot "
                        f"and require manual inspection/cleanup ({', '.join(prior_boot_paths)}; "
                        f"journal: {_pending_retirements_path()}).",
                        file=sys.stderr,
                    )
                    failed += len(prior_boot_paths)
                if rem_errs:
                    print(
                        f"[{now}] APPLY pending journal check error(s): {'; '.join(rem_errs)}",
                        file=sys.stderr,
                    )
                    failed += len(rem_errs)
    except (RuntimeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if acted == 0 and failed == 0:
        print(
            f"[{now}] {mode_tag} 0 idle broker candidates found "
            f"(matched detached candidates={len(candidates)}, skipped={skipped})"
        )
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
