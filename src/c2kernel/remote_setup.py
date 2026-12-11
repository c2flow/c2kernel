"""Standalone Python 3.8+ stdlib-only remote setup supervisor and artifact receiver.

Executed on the target Linux host via `ssh -T` (zero third-party imports, zero outbound
network, zero chip/vendor hardcoding). Modes:
  - `inspect`: strictly read-only preflight, work-root, mount/disk, state, and optional cache check
  - `adopt`:   atomic work-root ownership marker publication before first upload
  - `receive-blob`: stream one exact-size, SHA-256-verified immutable blob from stdin
  - `apply`:   single lock-holding supervisor (`locks/env` -> ascending `locks/device-<N>`),
               mandatory session/subgroup draining, atomic runtime publication, offline
               `uv pip sync` + ordered overlays, materialized smoke execution, and single
               `state.json` management
"""

import argparse
import base64
import collections
import csv
import ctypes
import errno
import fcntl
import hashlib
import io
import json
import os
import posixpath
import re
import secrets
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import threading
import time
import zipfile

WORK_ROOT_SCHEMA_VERSION = 1
STATE_SCHEMA_VERSION = 1
RUNTIME_COMPLETE_SCHEMA_VERSION = 1
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
REQUEST_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$", re.ASCII)
ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
CANON_SEP_RE = re.compile(r"[-_.]+")
ADOPT_TMP_RE = re.compile(r"^\.c2kernel-work-root\.tmp\.[1-9][0-9]*\.[0-9a-f]{12}$", re.ASCII)
FORBIDDEN_VISIBILITY_VARS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "IFS",
        "ENV",
        "BASH_ENV",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "TMPDIR",
        "UV_CACHE_DIR",
        "UV_CONFIG_FILE",
    }
)
MAX_DIAG_BYTES = 16384
MAX_TAR_MEMBERS = 40000
MAX_TAR_TOTAL_BYTES = 1024 * 1024 * 1024  # 1 GiB upper bound for standalone Python archive
MIN_INSTALL_MARGIN_FLOOR_BYTES = 512 * 1024 * 1024


def _utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _safe_write(stream, text):
    """Best-effort diagnostic write that never raises BrokenPipeError/OSError on closed pipes."""
    try:
        stream.write(text)
        stream.flush()
    except OSError:
        pass


def _check_not_expired_or_interrupted(supervisor, deadline, stage):
    if supervisor is not None and supervisor.received_signal is not None:
        raise RuntimeError("supervisor interrupted by signal %s before %s" % (supervisor.received_signal, stage))
    _remaining_step_budget(deadline, stage)


def _canonicalize_dist_name(name):
    return CANON_SEP_RE.sub("-", name).lower()


def _require_identifier(value, label):
    if not isinstance(value, str) or not IDENTIFIER_RE.fullmatch(value):
        raise ValueError("invalid %s: %r" % (label, value))
    return value


def _require_request_id(value, label="request_id"):
    """Enforce the single canonical publishing request-ID grammar (`YYYYMMDDTHHMMSSZ-<8hex>`)."""
    if not isinstance(value, str) or not REQUEST_ID_RE.fullmatch(value):
        raise ValueError("invalid canonical %s: %r" % (label, value))
    return value


def _validate_visibility_env_vars(raw):
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ValueError("visibility_env_vars must be a list of env var names")
    out = []
    seen = set()
    for item in raw:
        if not isinstance(item, str) or not ENV_VAR_RE.fullmatch(item):
            raise ValueError("invalid visibility env var name: %r" % (item,))
        if item in FORBIDDEN_VISIBILITY_VARS or item.startswith("C2KERNEL_"):
            raise ValueError("forbidden visibility env var name: %r" % (item,))
        if item in seen:
            raise ValueError("duplicate visibility env var name: %r" % (item,))
        seen.add(item)
        out.append(item)
    return tuple(out)


def _is_within(child, parent):
    try:
        common = os.path.commonpath([os.path.abspath(child), os.path.abspath(parent)])
    except ValueError:
        return False
    return common == os.path.abspath(parent)


def _remaining_step_budget(deadline, step_name):
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise TimeoutError("setup timeout expired before %s" % step_name)
    return remaining


def _default_margin_bytes(uv_meta, py_meta, wheels):
    wheel_sum = sum(int(w.get("size", 0)) for w in (wheels or []))
    py_size = int((py_meta or {}).get("size", 0))
    uv_size = int((uv_meta or {}).get("size", 0))
    derived = 5 * wheel_sum + 5 * py_size + 3 * uv_size + MIN_INSTALL_MARGIN_FLOOR_BYTES
    return max(MIN_INSTALL_MARGIN_FLOOR_BYTES, derived)


def _read_boot_id(proc_root="/proc"):
    path = os.path.join(proc_root, "sys", "kernel", "random", "boot_id")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            value = handle.read().strip()
            return value or None
    except OSError:
        return None


def _read_proc_stat(pid, proc_root="/proc"):
    """Parse `(status, parsed)` from Linux `/proc/<pid>/stat`.

    `status` is one of:
      - `"ok"`: `parsed == (state, ppid, pgrp, session, starttime)`
      - `"vanished"`: PID no longer exists (`ENOENT` / `ESRCH`)
      - `"unreadable"`: permission error or malformed/truncated stat record
    """
    path = os.path.join(proc_root, str(pid), "stat")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            raw = handle.read()
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ESRCH):
            return ("vanished", None)
        return ("unreadable", None)
    end_comm = raw.rfind(")")
    if end_comm == -1:
        return ("unreadable", None)
    fields = raw[end_comm + 2 :].split()
    if len(fields) < 20:
        return ("unreadable", None)
    try:
        state = fields[0]
        ppid = int(fields[1])
        pgrp = int(fields[2])
        session = int(fields[3])
        starttime = int(fields[19])
    except ValueError:
        return ("unreadable", None)
    return ("ok", (state, ppid, pgrp, session, starttime))


def _read_self_start_time(proc_root="/proc"):
    status, parsed = _read_proc_stat(os.getpid(), proc_root=proc_root)
    return parsed[4] if status == "ok" and parsed is not None else None


def _open_dir_nofollow(path):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("expected directory: %s" % path)
        if stat.S_IMODE(st.st_mode) & stat.S_IWOTH:
            raise ValueError("world-writable directory disallowed: %s" % path)
        return fd
    except Exception:
        os.close(fd)
        raise


def _file_sha256_and_size(path, *, dir_fd=None, deadline=None):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file: %s" % path)
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as handle:
            fd = None
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError("setup timeout expired while hashing %s" % path)
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                total += len(chunk)
        return digest.hexdigest(), total
    finally:
        if fd is not None:
            os.close(fd)


def _is_path_descendant(path, ancestor):
    """Component-aware POSIX path ancestry check (handles ancestor == '/' cleanly)."""
    p = posixpath.normpath(str(path))
    a = posixpath.normpath(str(ancestor))
    if a == "/":
        return p.startswith("/")
    return p == a or p.startswith(a + "/")


def _assert_no_symlink_components(base_root, target):
    """Reject symlinks from `base_root` down to `target` (for existing components)."""
    base_norm = posixpath.normpath(str(base_root))
    target_norm = posixpath.normpath(str(target))
    if not _is_path_descendant(target_norm, base_norm):
        raise ValueError("path escapes work_root: %s" % target)
    cur = base_norm
    rel = target_norm[len(base_norm) :].lstrip("/")
    parts = [p for p in rel.split("/") if p]
    for check_path in [cur] + [posixpath.join(cur, *parts[: i + 1]) for i in range(len(parts))]:
        try:
            st = os.lstat(check_path)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("symlink disallowed in managed path: %s" % check_path)


def _ensure_safe_dir(work_root, target_dir, mode=0o700, create=True):
    _assert_no_symlink_components(work_root, target_dir)
    if create:
        os.makedirs(target_dir, mode=mode, exist_ok=True)
    st = os.lstat(target_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("expected non-symlink directory: %s" % target_dir)
    if stat.S_IMODE(st.st_mode) & stat.S_IWOTH:
        raise ValueError("world-writable directory disallowed: %s" % target_dir)
    if create and hasattr(os, "getuid") and st.st_uid == os.getuid():
        os.chmod(target_dir, mode)


def _atomic_write_bytes_anchored(
    parent_dir, basename, raw_bytes, mode=0o600, *, pre_replace_check=None, parent_fd=None
):
    """Write `raw_bytes` atomically inside a verified `O_DIRECTORY|O_NOFOLLOW` parent fd."""
    owns_dir_fd = parent_fd is None
    dir_fd = _open_dir_nofollow(parent_dir) if owns_dir_fd else parent_fd
    tmp_name = ".%s.tmp.%d.%s" % (basename, os.getpid(), secrets.token_hex(6))
    fd = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, flags, mode, dir_fd=dir_fd)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(raw_bytes)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        if pre_replace_check is not None:
            pre_replace_check()
        os.replace(tmp_name, basename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    finally:
        if fd is not None:
            os.close(fd)
        if owns_dir_fd:
            os.close(dir_fd)


def _atomic_write_json(path, payload, mode=0o600, *, pre_replace_check=None, parent_fd=None):
    parent = os.path.dirname(path)
    basename = os.path.basename(path)
    raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_bytes_anchored(
        parent, basename, raw, mode=mode, pre_replace_check=pre_replace_check, parent_fd=parent_fd
    )


def _write_text_atomic(path, content, mode=0o644):
    parent = os.path.dirname(path)
    basename = os.path.basename(path)
    _atomic_write_bytes_anchored(parent, basename, content.encode("utf-8"), mode=mode)


def _read_json_nofollow(path):
    parent = os.path.dirname(path)
    basename = os.path.basename(path)
    dir_fd = _open_dir_nofollow(parent)
    fd = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(basename, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file: %s" % path)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = None
            return json.loads(handle.read())
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dir_fd)


def _inspect_work_root_marker(work_root):
    """Return `(status, marker_or_error)` without writing anything."""
    norm_root = posixpath.normpath(work_root)
    if not norm_root.startswith("/") or norm_root == "/":
        return ("invalid_path", "work_root must be non-root absolute POSIX path")
    try:
        st = os.lstat(norm_root)
    except FileNotFoundError:
        return ("missing_root", None)
    except OSError as error:
        return ("inaccessible", str(error))
    if stat.S_ISLNK(st.st_mode):
        return ("symlink", "work_root must not be a symlink")
    if not stat.S_ISDIR(st.st_mode):
        return ("not_dir", "work_root is not a directory")
    if stat.S_IMODE(st.st_mode) & stat.S_IWOTH:
        return ("world_writable", "work_root must not be world-writable")

    marker_path = os.path.join(norm_root, ".c2kernel-work-root.json")
    try:
        marker = _read_json_nofollow(marker_path)
    except FileNotFoundError:
        try:
            entries = os.listdir(norm_root)
        except OSError as error:
            return ("inaccessible", str(error))
        non_tmp_entries = [e for e in entries if not ADOPT_TMP_RE.fullmatch(e)]
        if not non_tmp_entries:
            return ("empty_root", None)
        return ("unrecognized_nonempty", "work_root is non-empty and lacks .c2kernel-work-root.json")
    except (OSError, ValueError, json.JSONDecodeError) as error:
        return ("invalid_marker", str(error))

    if (
        not isinstance(marker, dict)
        or marker.get("schema_version") != WORK_ROOT_SCHEMA_VERSION
        or marker.get("managed_by") != "c2kernel"
        or marker.get("work_root") != norm_root
    ):
        return ("invalid_marker", "marker schema or work_root path mismatch")
    return ("valid", marker)


def _verify_expected_mount(
    path,
    *,
    expected_mountpoint=None,
    expected_fstype=None,
    expected_mount_dev=None,
    expected_mount_ino=None,
    expected_anchor_path=None,
    expected_anchor_dev=None,
    expected_anchor_ino=None,
    dir_fd=None,
):
    norm_path = posixpath.normpath(path)
    disk = _disk_stats_for_path(norm_path)
    if expected_mountpoint is not None:
        exp_mp = posixpath.normpath(expected_mountpoint)
        if disk["mountpoint"] != exp_mp:
            raise ValueError(
                "backing mountpoint changed for %s: expected %r, got %r (fstype=%r)"
                % (norm_path, exp_mp, disk["mountpoint"], disk["fstype"])
            )
        if expected_fstype is not None and disk["fstype"] != expected_fstype:
            raise ValueError(
                "backing fstype changed for %s: expected %r, got %r"
                % (norm_path, expected_fstype, disk["fstype"])
            )
    if expected_mount_dev is not None and disk["mount_dev"] != expected_mount_dev:
        raise ValueError(
            "backing volume device changed for %s: expected dev=%d, got dev=%d"
            % (norm_path, expected_mount_dev, disk["mount_dev"])
        )
    if expected_mount_ino is not None and disk["mount_ino"] != expected_mount_ino:
        raise ValueError(
            "backing volume root inode changed for %s: expected ino=%d, got ino=%d"
            % (norm_path, expected_mount_ino, disk["mount_ino"])
        )
    if expected_anchor_path is not None:
        exp_anchor = posixpath.normpath(expected_anchor_path)
        if not _is_path_descendant(norm_path, exp_anchor):
            raise ValueError("path %s does not descend from expected anchor %r" % (norm_path, exp_anchor))
        try:
            st_anchor = os.lstat(exp_anchor)
        except OSError as error:
            raise ValueError("expected anchor directory %r no longer accessible: %s" % (exp_anchor, error))
        if stat.S_ISLNK(st_anchor.st_mode) or not stat.S_ISDIR(st_anchor.st_mode):
            raise ValueError("expected anchor %r is no longer a non-symlink directory" % (exp_anchor,))
        if expected_anchor_dev is not None and st_anchor.st_dev != expected_anchor_dev:
            raise ValueError(
                "backing anchor device changed for %s: expected dev=%d, got dev=%d"
                % (exp_anchor, expected_anchor_dev, st_anchor.st_dev)
            )
        if expected_anchor_ino is not None and st_anchor.st_ino != expected_anchor_ino:
            raise ValueError(
                "backing anchor inode changed for %s: expected ino=%d, got ino=%d"
                % (exp_anchor, expected_anchor_ino, st_anchor.st_ino)
            )
        if expected_mount_dev is not None and st_anchor.st_dev != expected_mount_dev:
            raise ValueError(
                "backing anchor %r no longer resides on expected volume dev=%d (got %d)"
                % (exp_anchor, expected_mount_dev, st_anchor.st_dev)
            )
    if dir_fd is not None:
        st_fd = os.fstat(dir_fd)
        if expected_mount_dev is not None and st_fd.st_dev != expected_mount_dev:
            raise ValueError(
                "directory fd for %s no longer resides on expected volume dev=%d (got %d)"
                % (norm_path, expected_mount_dev, st_fd.st_dev)
            )
        if expected_mountpoint is not None:
            exp_mp = posixpath.normpath(expected_mountpoint)
            try:
                mp_st = os.stat(exp_mp)
            except OSError as error:
                raise ValueError("expected mountpoint %r no longer accessible: %s" % (exp_mp, error))
            if st_fd.st_dev != mp_st.st_dev:
                raise ValueError("directory fd for %s no longer resides on mountpoint %r" % (norm_path, exp_mp))
            if expected_mount_ino is not None and mp_st.st_ino != expected_mount_ino:
                raise ValueError("expected mountpoint %r root inode changed" % (exp_mp,))
    return disk


def _deepest_existing_ancestor(path):
    cur = posixpath.normpath(path)
    while cur and cur != "/" and not os.path.exists(cur):
        cur = posixpath.dirname(cur)
    return cur or "/"


def _open_verified_dir_chain(
    target_path,
    *,
    expected_mountpoint=None,
    expected_fstype=None,
    expected_mount_dev=None,
    expected_mount_ino=None,
    expected_anchor_path=None,
    expected_anchor_dev=None,
    expected_anchor_ino=None,
    create=False,
    mode=0o700,
):
    """Open and verify the backing anchor directory BEFORE any write, then walk/create children via dir_fd."""
    target_norm = posixpath.normpath(target_path)
    _verify_expected_mount(
        target_norm,
        expected_mountpoint=expected_mountpoint,
        expected_fstype=expected_fstype,
        expected_mount_dev=expected_mount_dev,
        expected_mount_ino=expected_mount_ino,
        expected_anchor_path=expected_anchor_path,
        expected_anchor_dev=expected_anchor_dev,
        expected_anchor_ino=expected_anchor_ino,
    )
    if expected_anchor_path is not None:
        anchor_norm = posixpath.normpath(expected_anchor_path)
        if not _is_path_descendant(target_norm, anchor_norm):
            raise ValueError("target %s does not descend from expected anchor %r" % (target_norm, anchor_norm))
    else:
        anchor_norm = _deepest_existing_ancestor(target_norm)

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = _open_dir_nofollow(anchor_norm)
    try:
        st_anchor = os.fstat(cur_fd)
        if expected_anchor_dev is not None and st_anchor.st_dev != expected_anchor_dev:
            raise ValueError(
                "backing anchor device changed for %s: expected dev=%d, got dev=%d"
                % (anchor_norm, expected_anchor_dev, st_anchor.st_dev)
            )
        if expected_anchor_ino is not None and st_anchor.st_ino != expected_anchor_ino:
            raise ValueError(
                "backing anchor inode changed for %s: expected ino=%d, got ino=%d"
                % (anchor_norm, expected_anchor_ino, st_anchor.st_ino)
            )
        _verify_expected_mount(
            anchor_norm,
            expected_mountpoint=expected_mountpoint,
            expected_fstype=expected_fstype,
            expected_mount_dev=expected_mount_dev,
            expected_mount_ino=expected_mount_ino,
            expected_anchor_path=expected_anchor_path,
            expected_anchor_dev=expected_anchor_dev,
            expected_anchor_ino=expected_anchor_ino,
            dir_fd=cur_fd,
        )
        rel = target_norm[len(anchor_norm) :].lstrip("/")
        parts = [p for p in rel.split("/") if p]
        for part in parts:
            created_here = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    created_here = True
                except FileExistsError:
                    created_here = False
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            try:
                st_next = os.fstat(next_fd)
                if not stat.S_ISDIR(st_next.st_mode):
                    raise ValueError("expected directory component: %s" % part)
                if stat.S_IMODE(st_next.st_mode) & stat.S_IWOTH:
                    raise ValueError("world-writable directory disallowed: %s" % part)
                if st_next.st_dev != st_anchor.st_dev:
                    raise ValueError("directory component %s crossed filesystem boundary" % part)
                if created_here and hasattr(os, "getuid") and st_next.st_uid == os.getuid():
                    os.fchmod(next_fd, mode)
            except Exception:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _ensure_rel_dir_under_fd(base_fd, parts, *, mode=0o700):
    """Create/open relative subdirectory chain strictly under an already-verified parent directory fd."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    base_dev = os.fstat(base_fd).st_dev
    cur_fd = os.dup(base_fd)
    try:
        for part in parts:
            created_here = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    created_here = True
                except FileExistsError:
                    created_here = False
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            try:
                st_next = os.fstat(next_fd)
                if not stat.S_ISDIR(st_next.st_mode):
                    raise ValueError("expected directory component: %s" % part)
                if stat.S_IMODE(st_next.st_mode) & stat.S_IWOTH:
                    raise ValueError("world-writable directory disallowed: %s" % part)
                if st_next.st_dev != base_dev:
                    raise ValueError("subdirectory component %s crossed filesystem boundary" % part)
                if created_here and hasattr(os, "getuid") and st_next.st_uid == os.getuid():
                    os.fchmod(next_fd, mode)
            except Exception:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _adopt_work_root(
    work_root,
    request_id,
    *,
    expected_mountpoint=None,
    expected_fstype=None,
    expected_mount_dev=None,
    expected_mount_ino=None,
    expected_anchor_path=None,
    expected_anchor_dev=None,
    expected_anchor_ino=None,
):
    _require_request_id(request_id, "request_id")
    norm_root = posixpath.normpath(work_root)
    vol_kw = {
        "expected_mountpoint": expected_mountpoint,
        "expected_fstype": expected_fstype,
        "expected_mount_dev": expected_mount_dev,
        "expected_mount_ino": expected_mount_ino,
        "expected_anchor_path": expected_anchor_path,
        "expected_anchor_dev": expected_anchor_dev,
        "expected_anchor_ino": expected_anchor_ino,
    }
    _verify_expected_mount(norm_root, **vol_kw)
    status, detail = _inspect_work_root_marker(norm_root)
    if status == "valid":
        dir_fd = _open_verified_dir_chain(norm_root, create=False, **vol_kw)
        try:
            cache_fd = _ensure_rel_dir_under_fd(dir_fd, ("wheels", "sha256"), mode=0o700)
            os.close(cache_fd)
        finally:
            os.close(dir_fd)
        return detail
    if status not in ("missing_root", "empty_root"):
        raise ValueError("refusing to adopt work_root (%s): %s" % (status, detail))

    # Open and verify the backing anchor directory BEFORE creating work_root or writing any file!
    dir_fd = _open_verified_dir_chain(norm_root, create=(status == "missing_root"), mode=0o700, **vol_kw)
    tmp_name = ".c2kernel-work-root.tmp.%d.%s" % (os.getpid(), secrets.token_hex(6))
    payload = {
        "schema_version": WORK_ROOT_SCHEMA_VERSION,
        "managed_by": "c2kernel",
        "work_root": norm_root,
        "created_at": _utc_now(),
        "created_by_request_id": request_id,
    }
    raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = None
    try:
        st_root = os.fstat(dir_fd)
        if status == "empty_root" and hasattr(os, "getuid") and st_root.st_uid == os.getuid():
            os.fchmod(dir_fd, 0o700)
        _verify_expected_mount(norm_root, dir_fd=dir_fd, **vol_kw)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), 0o600)
        try:
            os.link(tmp_name, ".c2kernel-work-root.json", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except FileExistsError:
            win_status, win_detail = _inspect_work_root_marker(norm_root)
            if win_status != "valid":
                raise ValueError("concurrent work_root marker invalid (%s): %s" % (win_status, win_detail))
            payload = win_detail
        cache_fd = _ensure_rel_dir_under_fd(dir_fd, ("wheels", "sha256"), mode=0o700)
        os.close(cache_fd)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        os.close(dir_fd)

    return payload


def _unescape_proc_mount_field(text):
    return (
        text.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def _find_mount_info(real_path, st_dev, proc_mounts="/proc/mounts"):
    """Identify the backing mountpoint and filesystem type for `real_path`."""
    best_mp = None
    best_fs = None
    if proc_mounts and os.path.isfile(proc_mounts):
        try:
            with open(proc_mounts, "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    mp = posixpath.normpath(_unescape_proc_mount_field(parts[1]))
                    fstype = parts[2]
                    if not (real_path == mp or (mp == "/" and real_path.startswith("/")) or real_path.startswith(mp + "/")):
                        continue
                    try:
                        mp_st = os.stat(mp)
                    except OSError:
                        continue
                    if mp_st.st_dev != st_dev:
                        continue
                    if best_mp is None or len(mp) >= len(best_mp):
                        best_mp = mp
                        best_fs = fstype
        except OSError:
            best_mp = None
            best_fs = None
    if best_mp is not None:
        return best_mp, best_fs

    # Portable POSIX fallback when /proc/mounts is absent (e.g. macOS).
    cur = real_path
    while cur and cur != "/":
        parent = posixpath.dirname(cur)
        try:
            if os.stat(parent).st_dev != st_dev:
                return cur, None
        except OSError:
            return cur, None
        cur = parent
    return "/", None


def _disk_stats_for_path(path, proc_mounts="/proc/mounts"):
    cur = _deepest_existing_ancestor(path)
    st_vfs = os.statvfs(cur)
    cur_st = os.stat(cur)
    st_dev = cur_st.st_dev
    real_cur = os.path.realpath(cur)
    mountpoint, fstype = _find_mount_info(real_cur, st_dev, proc_mounts=proc_mounts)
    try:
        mp_st = os.stat(mountpoint)
    except OSError:
        mp_st = cur_st
    free_bytes = st_vfs.f_bavail * st_vfs.f_frsize
    total_bytes = st_vfs.f_blocks * st_vfs.f_frsize
    return {
        "checked_ancestor": cur,
        "mountpoint": mountpoint,
        "fstype": fstype,
        "mount_dev": int(mp_st.st_dev),
        "mount_ino": int(mp_st.st_ino),
        "anchor_path": cur,
        "anchor_dev": int(cur_st.st_dev),
        "anchor_ino": int(cur_st.st_ino),
        "free_bytes": free_bytes,
        "total_bytes": total_bytes,
    }


def _run_preflight_script(
    script_text,
    payload_dict,
    *,
    visibility_env_vars=(),
    timeout_sec=30,
    isolated_home="/nonexistent",
    supervisor=None,
    deadline=None,
):
    if deadline is not None:
        eff_timeout = min(float(timeout_sec), _remaining_step_budget(deadline, "preflight"))
    else:
        eff_timeout = float(timeout_sec)

    env = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "HOME": isolated_home,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "C2KERNEL_PREFLIGHT_CONFIG": json.dumps(payload_dict, ensure_ascii=False),
    }
    for key in ("LD_LIBRARY_PATH", "USER") + tuple(visibility_env_vars):
        if key in os.environ:
            env[key] = os.environ[key]

    if supervisor is not None:
        res = supervisor.run_supervised(
            [sys.executable, "-B", "-I", "-"],
            env=env,
            cwd="/",
            timeout_sec=eff_timeout,
            input_bytes=script_text.encode("utf-8"),
        )
        if res["timed_out"]:
            raise TimeoutError("preflight timed out")
        if res["interrupted"]:
            raise RuntimeError("preflight interrupted by signal")
        rc = res["returncode"]
        stdout = res["stdout"].strip()
        stderr = res["stderr"][:4000]
    else:
        try:
            proc = subprocess.run(
                [sys.executable, "-B", "-I", "-"],
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=eff_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise TimeoutError("preflight timed out")
        rc = proc.returncode
        stdout = proc.stdout.strip()
        stderr = proc.stderr[:4000]

    if rc != 0:
        return {
            "preflight_ok": False,
            "error": "preflight exited %d: %s" % (rc, (stderr or stdout)[:1000]),
            "stable_host_facts": {},
            "occupancy": "unknown",
            "resolved_devices": [],
        }
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as error:
        return {
            "preflight_ok": False,
            "error": "preflight returned invalid JSON: %s" % error,
            "stable_host_facts": {},
            "occupancy": "unknown",
            "resolved_devices": [],
        }
    if not isinstance(parsed, dict):
        return {
            "preflight_ok": False,
            "error": "preflight JSON must be an object",
            "stable_host_facts": {},
            "occupancy": "unknown",
            "resolved_devices": [],
        }
    return parsed


def _validate_state_record(data, work_root, expected_stack_id):
    """Strictly validate all required identity and status-specific fields of `state.json`."""
    if not isinstance(data, dict):
        return False, "state.json root must be an object"
    if data.get("schema_version") != STATE_SCHEMA_VERSION:
        return False, "invalid state.json schema_version"
    status = data.get("status")
    if status not in ("building", "failed", "ready"):
        return False, "invalid state.json status"
    if data.get("stack_id") != expected_stack_id:
        return False, "state.json stack_id=%r does not match expected %r" % (data.get("stack_id"), expected_stack_id)
    if not isinstance(data.get("stack_version"), str) or not data["stack_version"].strip():
        return False, "state.json missing valid stack_version"
    for hash_key in ("recipe_sha256", "lock_sha256"):
        val = data.get(hash_key)
        if not isinstance(val, str) or not SHA256_RE.fullmatch(val):
            return False, "state.json missing valid %s" % hash_key
    req_id = data.get("request_id")
    if not isinstance(req_id, str) or not REQUEST_ID_RE.fullmatch(req_id):
        return False, "state.json missing canonical request_id"
    updated_at = data.get("updated_at")
    if not isinstance(updated_at, str) or not updated_at.strip():
        return False, "state.json missing valid updated_at"

    if status == "building":
        sup_pid = data.get("supervisor_pid")
        if type(sup_pid) is not int or sup_pid <= 0:
            return False, "building state missing valid supervisor_pid"
        boot_id = data.get("boot_id")
        if boot_id is not None and (not isinstance(boot_id, str) or not boot_id.strip()):
            return False, "building state has invalid boot_id"
    elif status == "failed":
        if not isinstance(data.get("error"), str):
            return False, "failed state missing string error field"
    elif status == "ready":
        if not isinstance(data.get("verified_host_facts"), dict):
            return False, "ready state missing verified_host_facts"
        vdevs = data.get("verified_devices")
        if not isinstance(vdevs, list) or not vdevs or not all(type(d) is int and d >= 0 for d in vdevs):
            return False, "ready state missing valid verified_devices"
        py_dir = data.get("python_runtime_dir")
        uv_bin = data.get("uv_bin")
        if not isinstance(py_dir, str) or not py_dir or not _is_within(py_dir, os.path.join(work_root, "python")):
            return False, "ready state has invalid python_runtime_dir"
        if not isinstance(uv_bin, str) or not uv_bin or not _is_within(uv_bin, os.path.join(work_root, "bin")):
            return False, "ready state has invalid uv_bin"
    return True, None


def _inspect_stack_state(work_root, stack_id):
    """Read-only inspection of `envs/<stack_id>/state.json` and directory layout."""
    envs_dir = os.path.join(work_root, "envs")
    stack_dir = os.path.join(envs_dir, stack_id)
    try:
        _assert_no_symlink_components(work_root, stack_dir)
    except ValueError as error:
        return ("invalid_dir", str(error))
    try:
        st = os.lstat(stack_dir)
    except FileNotFoundError:
        return ("missing", None)
    except OSError as error:
        return ("inaccessible", str(error))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return ("invalid_dir", "stack path is not a regular directory")
    if stat.S_IMODE(st.st_mode) & stat.S_IWOTH:
        return ("invalid_dir", "stack path must not be world-writable")

    state_path = os.path.join(stack_dir, "state.json")
    try:
        data = _read_json_nofollow(state_path)
    except FileNotFoundError:
        entries = os.listdir(stack_dir)
        if not entries:
            return ("empty", None)
        return ("unrecognized_nonempty", "stack directory is populated without state.json")
    except (OSError, ValueError, json.JSONDecodeError) as error:
        return ("malformed", str(error))

    ok, err = _validate_state_record(data, work_root, stack_id)
    if not ok:
        return ("malformed", err)
    return ("present", data)


def _verify_managed_stack_layout(work_root, stack_id, expected_python_runtime_dir=None):
    """Verify managed stack leaves and venv directory chain reject symlinks escaping the managed runtime."""
    stack_dir = os.path.join(work_root, "envs", stack_id)
    venv_dir = os.path.join(stack_dir, "venv")
    venv_bin = os.path.join(venv_dir, "bin")
    venv_py = os.path.join(venv_bin, "python")
    activate = os.path.join(stack_dir, "activate-c2kernel.sh")
    smoke = os.path.join(stack_dir, "smoke.py")
    py_root_real = os.path.realpath(os.path.join(work_root, "python"))

    try:
        _assert_no_symlink_components(work_root, stack_dir)
        _assert_no_symlink_components(work_root, venv_bin)
        for dpath in (stack_dir, venv_dir, venv_bin):
            st_d = os.lstat(dpath)
            if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                return False
            if stat.S_IMODE(st_d.st_mode) & stat.S_IWOTH:
                return False
        for leaf in (activate, smoke):
            st_f = os.lstat(leaf)
            if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                return False
            if stat.S_IMODE(st_f.st_mode) & stat.S_IWOTH:
                return False
        if expected_python_runtime_dir:
            _assert_no_symlink_components(work_root, expected_python_runtime_dir)
            st_rt = os.lstat(expected_python_runtime_dir)
            if stat.S_ISLNK(st_rt.st_mode) or not stat.S_ISDIR(st_rt.st_mode):
                return False
        st_py = os.lstat(venv_py)
        if stat.S_ISLNK(st_py.st_mode):
            real_py = os.path.realpath(venv_py)
            target_root = os.path.realpath(expected_python_runtime_dir) if expected_python_runtime_dir else py_root_real
            if not _is_within(real_py, py_root_real) or not _is_within(real_py, target_root):
                return False
            st_real = os.stat(real_py)
            if not stat.S_ISREG(st_real.st_mode):
                return False
        elif not stat.S_ISREG(st_py.st_mode):
            return False
    except (OSError, ValueError):
        return False
    return True


def _is_ready_match(work_root, stack_id, state_data, recipe_sha256, stable_host_facts, target_devices):
    if not isinstance(state_data, dict):
        return False
    if state_data.get("status") != "ready":
        return False
    if state_data.get("recipe_sha256") != recipe_sha256:
        return False
    if state_data.get("verified_host_facts") != stable_host_facts:
        return False
    verified_devices = state_data.get("verified_devices")
    if not isinstance(verified_devices, list) or not target_devices:
        return False
    if not set(target_devices).issubset(set(verified_devices)):
        return False
    return _verify_managed_stack_layout(work_root, stack_id, state_data.get("python_runtime_dir"))


def _inspect_cached_blobs(work_root, required_artifacts, *, deadline=None):
    """Verify which `(digest, size)` entries already exist cleanly in `wheels/sha256/`."""
    cache_dir = os.path.join(work_root, "wheels", "sha256")
    present = []
    missing = []
    for item in required_artifacts:
        if deadline is not None:
            _remaining_step_budget(deadline, "inspect cached blobs")
        digest = item["sha256"]
        expected_size = item["size"]
        path = os.path.join(cache_dir, digest)
        ok = False
        try:
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode) and st.st_size == expected_size:
                actual_sha, actual_size = _file_sha256_and_size(path, deadline=deadline)
                if actual_sha == digest and actual_size == expected_size:
                    ok = True
        except TimeoutError:
            raise
        except (OSError, ValueError):
            ok = False
        if ok:
            present.append(digest)
        else:
            missing.append(digest)
    return present, missing


def _list_session_members_linux(
    child_sid, child_pgid, self_pid, self_pgid, proc_root="/proc", *, include_starttimes=False
):
    """Return `(matching_pids, matching_pgids)` (or 3-tuple with `{pid: starttime}` when `include_starttimes=True`)."""
    pids = set()
    pgids = set()
    starttimes = {}
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return (None, None, None) if include_starttimes else (None, None)
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == self_pid:
            continue
        status, parsed = _read_proc_stat(pid, proc_root=proc_root)
        if status == "vanished":
            continue
        if status != "ok" or parsed is None:
            # Indeterminate process visibility -> fail closed (never treat unreadable as vanished).
            return (None, None, None) if include_starttimes else (None, None)
        state, _ppid, pgrp, session, start_time = parsed
        # Record a matching leader's start time BEFORE skipping zombie entries so a
        # replaced zombie leader with live session children still vetoes signalling.
        if pid in (child_sid, child_pgid):
            starttimes[pid] = start_time
        if state in ("Z", "X"):
            continue
        if session == child_sid or pgrp == child_pgid:
            pids.add(pid)
            starttimes[pid] = start_time
            if pgrp > 0 and pgrp != self_pgid:
                pgids.add(pgrp)
    return (pids, pgids, starttimes) if include_starttimes else (pids, pgids)


def _list_session_members_darwin(child_sid, child_pgid, self_pid, self_pgid, *, include_starttimes=False):
    """macOS fallback using `proc_listallpids` + `os.getsid` / `os.getpgid` for local tests."""
    try:
        libc = ctypes.CDLL("libSystem.B.dylib")
        count = libc.proc_listallpids(None, 0)
        if count <= 0:
            return (None, None, None) if include_starttimes else (None, None)
        buf = (ctypes.c_int * (count + 128))()
        actual = libc.proc_listallpids(buf, ctypes.sizeof(buf))
        if actual < 0:
            return (None, None, None) if include_starttimes else (None, None)
    except Exception:
        return (None, None, None) if include_starttimes else (None, None)
    pids = set()
    pgids = set()
    for idx in range(actual):
        pid = buf[idx]
        if pid <= 0 or pid == self_pid:
            continue
        try:
            sid = os.getsid(pid)
            pgrp = os.getpgid(pid)
        except OSError as error:
            if error.errno == errno.ESRCH:
                continue
            return (None, None, None) if include_starttimes else (None, None)
        if sid == child_sid or pgrp == child_pgid:
            pids.add(pid)
            if pgrp > 0 and pgrp != self_pgid:
                pgids.add(pgrp)
    return (pids, pgids, None) if include_starttimes else (pids, pgids)


def _discover_session_members(
    child_sid, child_pgid, self_pid, self_pgid, proc_root="/proc", *, include_starttimes=False
):
    if os.path.isdir(proc_root):
        return _list_session_members_linux(
            child_sid, child_pgid, self_pid, self_pgid, proc_root=proc_root, include_starttimes=include_starttimes
        )
    if sys.platform == "darwin":
        return _list_session_members_darwin(
            child_sid, child_pgid, self_pid, self_pgid, include_starttimes=include_starttimes
        )
    return (None, None, None) if include_starttimes else (None, None)


def _unpack_discovered_members(raw):
    if len(raw) == 3:
        return raw[0], raw[1], raw[2]
    return raw[0], raw[1], None


def _has_conflicting_leader_starttime(child_sid, child_pgid, child_start_time, starttimes):
    """Return True iff `/proc` shows a live leader whose start time contradicts our recorded child."""
    if child_start_time is None or not isinstance(starttimes, dict):
        return False
    for leader_id in (child_sid, child_pgid):
        observed = starttimes.get(leader_id)
        if observed is not None and observed != child_start_time:
            return True
    return False


def _is_proven_original_session(child_sid, child_start_time, proc, starttimes):
    """Return True iff the scanned group is provably our original setup session (not a reused numeric ID)."""
    if (
        proc is not None
        and getattr(proc, "pid", None) == child_sid
        and proc.returncode is None
        and proc.poll() is None
    ):
        return True
    if (
        child_start_time is not None
        and isinstance(starttimes, dict)
        and starttimes.get(child_sid) == child_start_time
    ):
        return True
    return False


def _signal_targets(pids, pgids, sig):
    for pgid in sorted(pgids):
        try:
            os.killpg(pgid, sig)
        except OSError:
            pass
    for pid in sorted(pids):
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def _reap_child(proc):
    if proc is None:
        return
    try:
        proc.poll()
        if proc.returncode is None:
            proc.wait(timeout=0.05)
    except Exception:
        pass


def _drain_session(
    child_sid,
    child_pgid,
    proc,
    *,
    grace_sec=0.5,
    drain_timeout_sec=15.0,
    proc_root="/proc",
    allow_blind_killpg=False,
    require_proven_ownership=False,
    child_start_time=None,
):
    """Terminate and confirm exit of every process/subgroup in `child_sid` / `child_pgid`.

    Returns `True` iff visibility is confirmed and zero live non-zombie members remain.
    - On indeterminate visibility (`pids is None`), only signals `child_pgid` when the
      original child is STILL unreaped AFTER `_reap_child` (`proc.returncode is None` and
      `proc.poll() is None` with `proc.pid == child_pgid`).
    - When `require_proven_ownership=True` (used after an observation gap during extended lock holds),
      releases automatically on a confirmed empty scan, and NEVER signals a non-empty group unless
      `_is_proven_original_session` proves it is our original session (preventing signals against a
      reused numeric SID/PGID).
    """
    self_pid = os.getpid()
    self_pgid = os.getpgrp()
    _reap_child(proc)
    pids, pgids, starttimes = _unpack_discovered_members(
        _discover_session_members(
            child_sid, child_pgid, self_pid, self_pgid, proc_root=proc_root, include_starttimes=True
        )
    )
    if pids is None:
        if (
            allow_blind_killpg
            and not require_proven_ownership
            and proc is not None
            and getattr(proc, "pid", None) == child_pgid
            and proc.returncode is None
            and proc.poll() is None
        ):
            try:
                os.killpg(child_pgid, signal.SIGKILL)
            except OSError:
                pass
            _reap_child(proc)
        return False
    if not pids:
        return True
    if _has_conflicting_leader_starttime(child_sid, child_pgid, child_start_time, starttimes):
        return False
    if require_proven_ownership and not _is_proven_original_session(child_sid, child_start_time, proc, starttimes):
        return False

    _signal_targets(pids, pgids, signal.SIGTERM)
    grace_end = time.monotonic() + grace_sec
    while time.monotonic() < grace_end:
        _reap_child(proc)
        pids, pgids, starttimes = _unpack_discovered_members(
            _discover_session_members(
                child_sid, child_pgid, self_pid, self_pgid, proc_root=proc_root, include_starttimes=True
            )
        )
        if pids is None:
            return False
        if not pids:
            return True
        if _has_conflicting_leader_starttime(child_sid, child_pgid, child_start_time, starttimes):
            return False
        time.sleep(0.05)

    deadline = time.monotonic() + drain_timeout_sec
    while time.monotonic() < deadline:
        _reap_child(proc)
        pids, pgids, starttimes = _unpack_discovered_members(
            _discover_session_members(
                child_sid, child_pgid, self_pid, self_pgid, proc_root=proc_root, include_starttimes=True
            )
        )
        if pids is None:
            return False
        if not pids:
            return True
        if _has_conflicting_leader_starttime(child_sid, child_pgid, child_start_time, starttimes):
            return False
        if require_proven_ownership and not _is_proven_original_session(child_sid, child_start_time, proc, starttimes):
            return False
        _signal_targets(pids, pgids, signal.SIGKILL)
        time.sleep(0.05)

    _reap_child(proc)
    pids, _pgids, _starts = _unpack_discovered_members(
        _discover_session_members(
            child_sid, child_pgid, self_pid, self_pgid, proc_root=proc_root, include_starttimes=True
        )
    )
    return pids is not None and not pids


def _drain_nonblocking_pipes(open_fds, out_fd, err_fd, out_chunks, err_chunks, out_len, err_len, max_wait=0.0):
    """Collect bounded buffered diagnostics with strict wall-clock and read-count exit bounds."""
    end = time.monotonic() + max_wait
    for _ in range(64):
        if not open_fds or (out_len >= MAX_DIAG_BYTES and err_len >= MAX_DIAG_BYTES):
            break
        remaining = end - time.monotonic()
        if max_wait > 0.0 and remaining <= 0.0:
            break
        wait = max(0.0, remaining) if max_wait > 0.0 else 0.0
        ready, _, _ = select.select(open_fds, [], [], wait)
        if not ready:
            break
        for rfd in ready:
            try:
                chunk = os.read(rfd, 8192)
            except BlockingIOError:
                continue
            except OSError:
                chunk = b""
            if not chunk:
                open_fds.remove(rfd)
                continue
            if rfd == out_fd:
                if out_len < MAX_DIAG_BYTES:
                    take = chunk[: MAX_DIAG_BYTES - out_len]
                    out_chunks.append(take)
                    out_len += len(take)
            else:
                if err_len < MAX_DIAG_BYTES:
                    take = chunk[: MAX_DIAG_BYTES - err_len]
                    err_chunks.append(take)
                    err_len += len(take)
        if max_wait <= 0.0:
            break
    return out_len, err_len


def _write_pipe_and_close(stream, raw_bytes):
    try:
        view = memoryview(raw_bytes)
        offset = 0
        while offset < len(view):
            stream.write(view[offset : offset + 65536])
            offset += 65536
        stream.flush()
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


class _Supervisor:
    """Owns self-managed locks (`locks/env` -> ascending `locks/device-<N>`) and drains child sessions."""

    def __init__(self, work_root, *, work_root_fd=None, proc_root="/proc", drain_timeout_sec=15.0):
        self.work_root = posixpath.normpath(work_root)
        self._work_root_fd = work_root_fd
        self._locks_dir_fd = None
        self.proc_root = proc_root
        self.drain_timeout_sec = drain_timeout_sec
        self._lock_fds = []
        self.received_signal = None
        self.drain_unconfirmed = False
        self._unconfirmed_target = None
        self._retained_stages = []
        self.retained_stage_dirs = []
        self._prev_handlers = {}

    def install_signal_handlers(self):
        def _handler(signum, _frame):
            if self.received_signal is None:
                self.received_signal = signum

        for sig_name in ("SIGHUP", "SIGPIPE", "SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                self._prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handler)

    def restore_signal_handlers(self):
        for sig, prev in self._prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except OSError:
                pass
        self._prev_handlers.clear()

    def _open_and_lock_in_dir(self, dir_fd, basename, label_path, lock_flags):
        fd = None
        try:
            st_dir = os.fstat(dir_fd)
            if not stat.S_ISDIR(st_dir.st_mode):
                raise ValueError("lock directory is not a directory: %s" % os.path.dirname(label_path))
            if hasattr(os, "getuid") and st_dir.st_uid != os.getuid():
                raise ValueError("lock directory must be owned by current user: %s" % os.path.dirname(label_path))
            dir_mode = stat.S_IMODE(st_dir.st_mode)
            if dir_mode & stat.S_IWOTH:
                raise ValueError("world-writable lock directory disallowed: %s" % os.path.dirname(label_path))
            if dir_mode & 0o077:
                raise ValueError("lock directory permissions too broad (expected 0700): %s" % os.path.dirname(label_path))
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(basename, flags, 0o600, dir_fd=dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("lock file is not a regular file: %s" % label_path)
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise ValueError("lock file must be owned by current user: %s" % label_path)
            file_mode = stat.S_IMODE(st.st_mode)
            if file_mode & stat.S_IWOTH:
                raise ValueError("world-writable lock file disallowed: %s" % label_path)
            if file_mode & 0o077:
                raise ValueError("lock file permissions too broad (expected 0600): %s" % label_path)
            fcntl.flock(fd, lock_flags)
            self._lock_fds.append(fd)
            fd = None
        finally:
            if fd is not None:
                os.close(fd)

    def _open_and_lock(self, path, lock_flags):
        if self._locks_dir_fd is not None:
            self._open_and_lock_in_dir(self._locks_dir_fd, os.path.basename(path), path, lock_flags)
            return
        _assert_no_symlink_components(self.work_root, path)
        parent = os.path.dirname(path)
        basename = os.path.basename(path)
        dir_fd = _open_dir_nofollow(parent)
        try:
            self._open_and_lock_in_dir(dir_fd, basename, path, lock_flags)
        finally:
            os.close(dir_fd)

    def acquire_env_lock(self):
        locks_dir = os.path.join(self.work_root, "locks")
        if self._work_root_fd is not None:
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            wr_dev = os.fstat(self._work_root_fd).st_dev
            created = False
            try:
                lfd = os.open("locks", dir_flags, dir_fd=self._work_root_fd)
            except FileNotFoundError:
                try:
                    os.mkdir("locks", 0o700, dir_fd=self._work_root_fd)
                    created = True
                except FileExistsError:
                    created = False
                lfd = os.open("locks", dir_flags, dir_fd=self._work_root_fd)
            try:
                st = os.fstat(lfd)
                if not stat.S_ISDIR(st.st_mode):
                    raise ValueError("lock directory must be a non-symlink directory: %s" % locks_dir)
                if st.st_dev != wr_dev:
                    raise ValueError("lock directory crossed filesystem boundary: %s" % locks_dir)
                if hasattr(os, "getuid") and st.st_uid != os.getuid():
                    raise ValueError("lock directory must be owned by current user: %s" % locks_dir)
                if created:
                    os.fchmod(lfd, 0o700)
                    st = os.fstat(lfd)
                dir_mode = stat.S_IMODE(st.st_mode)
                if dir_mode & stat.S_IWOTH:
                    raise ValueError("world-writable lock directory disallowed: %s" % locks_dir)
                if dir_mode & 0o077:
                    raise ValueError("lock directory permissions too broad (expected 0700): %s" % locks_dir)
                if self._locks_dir_fd is not None:
                    os.close(self._locks_dir_fd)
                self._locks_dir_fd = lfd
                lfd = None
            finally:
                if lfd is not None:
                    os.close(lfd)
            self._open_and_lock_in_dir(
                self._locks_dir_fd, "env", os.path.join(locks_dir, "env"), fcntl.LOCK_EX | fcntl.LOCK_NB
            )
            return

        _assert_no_symlink_components(self.work_root, locks_dir)
        created = False
        try:
            st = os.lstat(locks_dir)
        except FileNotFoundError:
            try:
                os.mkdir(locks_dir, 0o700)
                created = True
            except FileExistsError:
                created = False
            st = os.lstat(locks_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ValueError("lock directory must be a non-symlink directory: %s" % locks_dir)
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise ValueError("lock directory must be owned by current user: %s" % locks_dir)
        if created:
            os.chmod(locks_dir, 0o700)
            st = os.lstat(locks_dir)
        dir_mode = stat.S_IMODE(st.st_mode)
        if dir_mode & stat.S_IWOTH:
            raise ValueError("world-writable lock directory disallowed: %s" % locks_dir)
        if dir_mode & 0o077:
            raise ValueError("lock directory permissions too broad (expected 0700): %s" % locks_dir)
        self._open_and_lock(os.path.join(locks_dir, "env"), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def acquire_device_locks(self, devices):
        locks_dir = os.path.join(self.work_root, "locks")
        for dev in sorted(set(devices)):
            self._open_and_lock(os.path.join(locks_dir, "device-%d" % dev), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def retain_stage_dir(self, parent_fd, stage_name, stage_path):
        """Record a staged runtime tree retained while process drain is unconfirmed."""
        dup_fd = os.dup(parent_fd)
        self._retained_stages.append((dup_fd, stage_name, stage_path))
        self.retained_stage_dirs.append(stage_path)

    def _cleanup_retained_stages(self):
        while self._retained_stages:
            pfd, stage_name, _stage_path = self._retained_stages.pop()
            try:
                _rmtree_at(pfd, stage_name)
            except OSError:
                pass
            finally:
                try:
                    os.close(pfd)
                except OSError:
                    pass

    def _close_retained_stage_fds(self):
        while self._retained_stages:
            pfd, _stage_name, _stage_path = self._retained_stages.pop()
            try:
                os.close(pfd)
            except OSError:
                pass

    def release_all_locks(self):
        self._close_retained_stage_fds()
        while self._lock_fds:
            fd = self._lock_fds.pop()
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
        if self._locks_dir_fd is not None:
            try:
                os.close(self._locks_dir_fd)
            except OSError:
                pass
            self._locks_dir_fd = None

    def hold_locks_until_confirmed(self, *, poll_sec=0.25):
        """Keep the lock-owning supervisor alive until cleanup is confirmed or operator terminates it."""
        if not self.drain_unconfirmed or self._unconfirmed_target is None:
            return
        if len(self._unconfirmed_target) == 4:
            child_sid, child_pgid, proc, child_start_time = self._unconfirmed_target
        else:
            child_sid, child_pgid, proc = self._unconfirmed_target
            child_start_time = None
        stop_requested = [False]

        def _operator_stop(signum, _frame):
            stop_requested[0] = True

        # Ignore SSH disconnect signals so kernel locks remain held if the lab drops SSH.
        for ign_name in ("SIGHUP", "SIGPIPE"):
            sig = getattr(signal, ign_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, signal.SIG_IGN)
                except OSError:
                    pass
        for stop_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, stop_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _operator_stop)
                except OSError:
                    pass

        last_warn = 0.0
        retained_note = (
            ", retained_stage_dirs=%r" % (self.retained_stage_dirs,) if self.retained_stage_dirs else ""
        )
        while not stop_requested[0]:
            now = time.monotonic()
            if now - last_warn >= 30.0:
                _safe_write(
                    sys.stderr,
                    "setup process session cleanup unconfirmed (sid=%d, supervisor_pid=%d%s); "
                    "holding locks until cleanup is confirmed or operator terminates supervisor\n"
                    % (child_sid, os.getpid(), retained_note),
                )
                last_warn = now
            drained = _drain_session(
                child_sid,
                child_pgid,
                proc,
                grace_sec=0.05,
                drain_timeout_sec=0.2,
                proc_root=self.proc_root,
                allow_blind_killpg=False,
                require_proven_ownership=True,
                child_start_time=child_start_time,
            )
            if drained:
                self.drain_unconfirmed = False
                self._cleanup_retained_stages()
                _safe_write(
                    sys.stderr,
                    "setup process session cleanup confirmed (sid=%d); releasing locks and exiting failed\n" % child_sid,
                )
                return
            time.sleep(max(0.05, float(poll_sec)))

    def run_supervised(self, argv, *, env, cwd, timeout_sec, input_bytes=None):
        """Launch `argv` in a new session; start draining on child exit and require confirmed drain."""
        if self.received_signal is not None:
            raise RuntimeError("supervisor interrupted by signal %s" % self.received_signal)
        if timeout_sec <= 0.0:
            raise TimeoutError("setup timeout expired before launching supervised step")

        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
            start_new_session=True,
            close_fds=True,
        )
        t_in = None
        if input_bytes is not None and proc.stdin is not None:
            t_in = threading.Thread(target=_write_pipe_and_close, args=(proc.stdin, input_bytes), daemon=True)
            t_in.start()

        child_sid = proc.pid
        child_pgid = proc.pid
        st_kind, st_parsed = _read_proc_stat(proc.pid, proc_root=self.proc_root)
        child_start_time = st_parsed[4] if st_kind == "ok" and st_parsed is not None else None
        deadline = time.monotonic() + float(timeout_sec)
        timed_out = False
        interrupted = False
        out_chunks = []
        err_chunks = []
        out_len = 0
        err_len = 0

        out_fd = proc.stdout.fileno()
        err_fd = proc.stderr.fileno()
        os.set_blocking(out_fd, False)
        os.set_blocking(err_fd, False)
        open_fds = [out_fd, err_fd]

        try:
            while True:
                if self.received_signal is not None:
                    interrupted = True
                    break
                if proc.poll() is not None:
                    # Direct child exited: collect any already-buffered bytes within strict exit bound,
                    # then proceed straight to session drain (do NOT wait on grandchildren holding stdout).
                    out_len, err_len = _drain_nonblocking_pipes(
                        open_fds, out_fd, err_fd, out_chunks, err_chunks, out_len, err_len, max_wait=0.02
                    )
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    timed_out = True
                    break
                if open_fds:
                    ready, _, _ = select.select(open_fds, [], [], min(0.05, remaining))
                    for rfd in ready:
                        try:
                            chunk = os.read(rfd, 8192)
                        except BlockingIOError:
                            continue
                        except OSError:
                            chunk = b""
                        if not chunk:
                            open_fds.remove(rfd)
                            continue
                        if rfd == out_fd:
                            if out_len < MAX_DIAG_BYTES:
                                take = chunk[: MAX_DIAG_BYTES - out_len]
                                out_chunks.append(take)
                                out_len += len(take)
                        else:
                            if err_len < MAX_DIAG_BYTES:
                                take = chunk[: MAX_DIAG_BYTES - err_len]
                                err_chunks.append(take)
                                err_len += len(take)
                else:
                    time.sleep(min(0.05, remaining))
        finally:
            drained = _drain_session(
                child_sid,
                child_pgid,
                proc,
                drain_timeout_sec=self.drain_timeout_sec,
                proc_root=self.proc_root,
                allow_blind_killpg=True,
                child_start_time=child_start_time,
            )
            # Collect any final buffered diagnostics once grandchildren have closed pipe writers.
            out_len, err_len = _drain_nonblocking_pipes(
                open_fds, out_fd, err_fd, out_chunks, err_chunks, out_len, err_len, max_wait=0.05 if drained else 0.0
            )
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            if t_in is not None:
                t_in.join(timeout=1.0)
            try:
                proc.stdout.close()
            except OSError:
                pass
            try:
                proc.stderr.close()
            except OSError:
                pass
            if not drained:
                self.drain_unconfirmed = True
                self._unconfirmed_target = (child_sid, child_pgid, proc, child_start_time)
                _safe_write(
                    sys.stderr,
                    "setup process session cleanup unconfirmed (sid=%d); retaining locks until confirmed or operator action\n"
                    % child_sid,
                )

        if self.drain_unconfirmed:
            raise RuntimeError("setup process session cleanup unconfirmed (sid=%d)" % child_sid)

        stdout_text = b"".join(out_chunks).decode("utf-8", errors="replace")
        stderr_text = b"".join(err_chunks).decode("utf-8", errors="replace")
        return {
            "returncode": proc.returncode,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "timed_out": timed_out,
            "interrupted": interrupted,
            "drain_unconfirmed": False,
        }


def _rmtree_at(parent_fd, name):
    """Recursively remove `name` strictly relative to pinned `parent_fd` without traversing symlinks."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        os.unlink(name, dir_fd=parent_fd)
        return
    sub_fd = os.open(name, dir_flags, dir_fd=parent_fd)
    try:
        for child in os.listdir(sub_fd):
            _rmtree_at(sub_fd, child)
    finally:
        os.close(sub_fd)
    os.rmdir(name, dir_fd=parent_fd)


def _open_verified_blob(work_root, expected_sha256, expected_size, *, wr_fd=None):
    """Open, hash-verify, rewind, and return a read-only file object for a cached blob."""
    if wr_fd is not None:
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        wr_dev = os.fstat(wr_fd).st_dev
        wheels_fd = os.open("wheels", dir_flags, dir_fd=wr_fd)
        try:
            if os.fstat(wheels_fd).st_dev != wr_dev:
                raise ValueError("wheels directory crossed filesystem boundary")
            sha_fd = os.open("sha256", dir_flags, dir_fd=wheels_fd)
        finally:
            os.close(wheels_fd)
        try:
            if os.fstat(sha_fd).st_dev != wr_dev:
                raise ValueError("wheels/sha256 directory crossed filesystem boundary")
            fd = os.open(expected_sha256, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=sha_fd)
        finally:
            os.close(sha_fd)
    else:
        blob_path = os.path.join(work_root, "wheels", "sha256", expected_sha256)
        fd = os.open(blob_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("cached blob is not a regular file: %s" % expected_sha256)
        handle = os.fdopen(fd, "rb")
        fd = None
        try:
            hasher = hashlib.sha256()
            total = 0
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
                total += len(chunk)
            if hasher.hexdigest() != expected_sha256 or total != expected_size:
                raise ValueError("cached artifact corrupted: %s" % expected_sha256)
            handle.seek(0)
            return handle
        except Exception:
            handle.close()
            raise
    finally:
        if fd is not None:
            os.close(fd)


def _open_tar_parent_fd(root_fd, rel_dir, *, create=True):
    """Walk/create relative directory path strictly inside pinned `root_fd`, rejecting any symlink component."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = os.dup(root_fd)
    if not rel_dir or rel_dir == ".":
        return cur_fd
    try:
        for part in rel_dir.split("/"):
            if not part or part == ".":
                continue
            if part == "..":
                raise ValueError("tar path traversal rejected: %r" % (rel_dir,))
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o755, dir_fd=cur_fd)
                st = os.lstat(part, dir_fd=cur_fd)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError("tar member traverses symlink component: %s" % part)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError("tar parent is not a directory: %s" % part)
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _verify_tar_symlink_chain_fd(root_fd, start_rel):
    """Resolve a relative symlink in exact POSIX filesystem order strictly inside `root_fd`."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    pending = collections.deque(p for p in start_rel.split("/") if p and p != ".")
    dir_stack = [os.dup(root_fd)]
    hops = 0
    steps = 0
    try:
        while pending:
            steps += 1
            if steps > 4096:
                raise ValueError("escaping or cyclic symlink chain rejected in tar: %s" % start_rel)
            comp = pending.popleft()
            if not comp or comp == ".":
                continue
            if comp == "..":
                if len(dir_stack) <= 1:
                    raise ValueError("escaping symlink rejected in tar: %s" % start_rel)
                os.close(dir_stack.pop())
                continue
            cur_fd = dir_stack[-1]
            try:
                st = os.lstat(comp, dir_fd=cur_fd)
            except FileNotFoundError:
                depth = len(dir_stack)
                for rem in pending:
                    if not rem or rem == ".":
                        continue
                    if rem == "..":
                        depth -= 1
                        if depth < 0:
                            raise ValueError("escaping symlink rejected in tar: %s" % start_rel)
                    else:
                        depth += 1
                return
            if stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > 40:
                    raise ValueError("escaping or cyclic symlink chain rejected in tar: %s" % start_rel)
                target_link = os.readlink(comp, dir_fd=cur_fd)
                if not target_link or os.path.isabs(target_link) or "\x00" in target_link:
                    raise ValueError("escaping symlink target in tar: %s -> %r" % (start_rel, target_link))
                target_parts = [seg for seg in target_link.split("/") if seg and seg != "."]
                if len(pending) + len(target_parts) > 4096:
                    raise ValueError("escaping or cyclic symlink chain rejected in tar: %s" % start_rel)
                for seg in reversed(target_parts):
                    pending.appendleft(seg)
                continue
            if stat.S_ISDIR(st.st_mode):
                if pending:
                    dir_stack.append(os.open(comp, dir_flags, dir_fd=cur_fd))
                continue
            if pending:
                depth = len(dir_stack)
                for rem in pending:
                    if not rem or rem == ".":
                        continue
                    if rem == "..":
                        depth -= 1
                        if depth < 0:
                            raise ValueError("escaping symlink rejected in tar: %s" % start_rel)
                    else:
                        depth += 1
                return
    finally:
        for fd in dir_stack:
            os.close(fd)


def _safe_extract_tar_gz(archive_path, dest_dir=None, *, dest_fd=None, archive_fileobj=None):
    """Bounded, FD-anchored tar.gz extraction preserving internal relative symlinks without pathname writes."""
    owns_dest_fd = dest_fd is None
    if owns_dest_fd:
        if not dest_dir:
            raise ValueError("dest_dir or dest_fd is required for tar extraction")
        dest_abs = os.path.abspath(dest_dir)
        root_fd = _open_dir_nofollow(dest_abs)
    else:
        st_root = os.fstat(dest_fd)
        if not stat.S_ISDIR(st_root.st_mode):
            raise ValueError("extraction dest_fd is not a directory")
        root_fd = dest_fd

    member_count = 0
    total_bytes = 0
    created_symlinks = []
    try:
        tf_ctx = tarfile.open(fileobj=archive_fileobj, mode="r:gz") if archive_fileobj is not None else tarfile.open(archive_path, "r:gz")
        with tf_ctx as tf:
            for member in tf:
                member_count += 1
                if member_count > MAX_TAR_MEMBERS:
                    raise ValueError("tar archive exceeds member limit (%d)" % MAX_TAR_MEMBERS)
                name = member.name
                if not name or name.startswith("/") or "\x00" in name:
                    raise ValueError("unsafe tar member path: %r" % (name,))
                norm_rel = posixpath.normpath(name)
                if norm_rel == "." and member.isdir():
                    continue
                if norm_rel == ".." or norm_rel.startswith("../"):
                    raise ValueError("tar path traversal rejected: %r" % (name,))
                parent_rel = posixpath.dirname(norm_rel)
                base_name = posixpath.basename(norm_rel)
                if base_name in ("", ".", ".."):
                    raise ValueError("unsafe tar member basename: %r" % (name,))

                parent_fd = _open_tar_parent_fd(root_fd, parent_rel, create=True)
                try:
                    if member.isdir():
                        try:
                            st = os.lstat(base_name, dir_fd=parent_fd)
                            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                                raise ValueError("tar directory collides with non-directory: %r" % (name,))
                        except FileNotFoundError:
                            os.mkdir(base_name, 0o755, dir_fd=parent_fd)
                    elif member.isreg():
                        total_bytes += member.size
                        if total_bytes > MAX_TAR_TOTAL_BYTES:
                            raise ValueError("tar archive exceeds unpacked size limit")
                        try:
                            os.lstat(base_name, dir_fd=parent_fd)
                            raise ValueError("tar regular file collides with existing path: %r" % (name,))
                        except FileNotFoundError:
                            pass
                        src = tf.extractfile(member)
                        if src is None:
                            raise ValueError("unable to read tar member: %r" % (name,))
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                        mode = stat.S_IMODE(member.mode) & 0o755
                        fd = os.open(base_name, flags, mode, dir_fd=parent_fd)
                        try:
                            with src, os.fdopen(fd, "wb") as out_f:
                                fd = None
                                shutil.copyfileobj(src, out_f, 1024 * 1024)
                                out_f.flush()
                                os.fchmod(out_f.fileno(), mode)
                        finally:
                            if fd is not None:
                                os.close(fd)
                    elif member.issym():
                        linkname = member.linkname
                        if not linkname or os.path.isabs(linkname) or "\x00" in linkname:
                            raise ValueError("absolute or invalid symlink rejected in tar: %r -> %r" % (name, linkname))
                        try:
                            os.lstat(base_name, dir_fd=parent_fd)
                            raise ValueError("tar symlink collides with existing path: %r" % (name,))
                        except FileNotFoundError:
                            pass
                        os.symlink(linkname, base_name, dir_fd=parent_fd)
                        created_symlinks.append(norm_rel)
                    elif member.islnk():
                        linkname = member.linkname
                        if not linkname or os.path.isabs(linkname) or "\x00" in linkname:
                            raise ValueError("absolute or invalid hardlink rejected in tar: %r -> %r" % (name, linkname))
                        link_norm = posixpath.normpath(linkname)
                        if link_norm == ".." or link_norm.startswith("../"):
                            raise ValueError("escaping hardlink rejected in tar: %r -> %r" % (name, linkname))
                        src_parent_rel = posixpath.dirname(link_norm)
                        src_base = posixpath.basename(link_norm)
                        src_parent_fd = _open_tar_parent_fd(root_fd, src_parent_rel, create=False)
                        try:
                            st_src = os.lstat(src_base, dir_fd=src_parent_fd)
                            if stat.S_ISLNK(st_src.st_mode) or not stat.S_ISREG(st_src.st_mode):
                                raise ValueError("hardlink source must be regular file in tar: %r -> %r" % (name, linkname))
                            try:
                                os.lstat(base_name, dir_fd=parent_fd)
                                raise ValueError("tar hardlink collides with existing path: %r" % (name,))
                            except FileNotFoundError:
                                pass
                            os.link(src_base, base_name, src_dir_fd=src_parent_fd, dst_dir_fd=parent_fd)
                        finally:
                            os.close(src_parent_fd)
                    else:
                        raise ValueError("unsupported special tar member type: %r" % (name,))
                finally:
                    os.close(parent_fd)

        # Final pass catches multi-hop chained symlinks created in any archive order purely via root_fd.
        for sym_rel in created_symlinks:
            _verify_tar_symlink_chain_fd(root_fd, sym_rel)
    finally:
        if owns_dest_fd:
            os.close(root_fd)


def _ensure_uv_runtime(work_root, uv_meta, *, wr_fd=None, verify_volume=None):
    """Stage, verify, and atomically publish the pinned static `uv` executable."""
    if verify_volume is not None:
        verify_volume()
    bin_root = os.path.join(work_root, "bin")
    final_name = "uv-%s-%s" % (uv_meta["version"], uv_meta["binary_sha256"][:12])
    final_dir = os.path.join(bin_root, final_name)
    final_bin = os.path.join(final_dir, "uv")
    complete_file = os.path.join(final_dir, ".complete.json")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)

    bin_fd = None
    try:
        if wr_fd is not None:
            bin_fd = _ensure_rel_dir_under_fd(wr_fd, ("bin",), mode=0o755)
        else:
            _ensure_safe_dir(work_root, bin_root, mode=0o755, create=True)
            bin_fd = _open_dir_nofollow(bin_root)

        try:
            st_final = os.lstat(final_name, dir_fd=bin_fd)
        except FileNotFoundError:
            st_final = None
        if st_final is not None:
            if stat.S_ISLNK(st_final.st_mode) or not stat.S_ISDIR(st_final.st_mode):
                raise ValueError("unexpected non-directory at uv runtime path: %s" % final_dir)
            if verify_volume is not None:
                verify_volume()
            meta = _read_json_nofollow(complete_file)
            if meta.get("binary_sha256") != uv_meta["binary_sha256"] or meta.get("wheel_sha256") != uv_meta["sha256"]:
                raise ValueError("uv runtime marker mismatch at %s" % final_dir)
            actual_sha, _ = _file_sha256_and_size(final_bin)
            if actual_sha != uv_meta["binary_sha256"]:
                raise ValueError("uv binary digest mismatch at %s" % final_bin)
            return final_bin

        if verify_volume is not None:
            verify_volume()
        stage_name = ".stage-uv-%d-%s" % (os.getpid(), secrets.token_hex(6))
        stage_dir = os.path.join(bin_root, stage_name)
        blob_handle = _open_verified_blob(work_root, uv_meta["sha256"], uv_meta["size"], wr_fd=wr_fd)
        stage_created = False
        stage_fd = None
        try:
            with blob_handle:
                os.mkdir(stage_name, 0o755, dir_fd=bin_fd)
                stage_created = True
                stage_fd = os.open(stage_name, dir_flags, dir_fd=bin_fd)
                with zipfile.ZipFile(blob_handle, "r") as zf:
                    raw_bin = zf.read(uv_meta["binary_member"])
                bin_sha = hashlib.sha256(raw_bin).hexdigest()
                if bin_sha != uv_meta["binary_sha256"]:
                    raise ValueError("extracted uv binary digest mismatch")
                bflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                bfd = os.open("uv", bflags, 0o755, dir_fd=stage_fd)
                with os.fdopen(bfd, "wb") as handle:
                    handle.write(raw_bin)
                    handle.flush()
                    os.fsync(handle.fileno())
                    os.fchmod(handle.fileno(), 0o755)
                _atomic_write_json(
                    os.path.join(stage_dir, ".complete.json"),
                    {
                        "schema_version": RUNTIME_COMPLETE_SCHEMA_VERSION,
                        "version": uv_meta["version"],
                        "wheel_sha256": uv_meta["sha256"],
                        "binary_sha256": uv_meta["binary_sha256"],
                    },
                    mode=0o644,
                    parent_fd=stage_fd,
                )
                os.close(stage_fd)
                stage_fd = None
                if verify_volume is not None:
                    verify_volume()
                os.rename(stage_name, final_name, src_dir_fd=bin_fd, dst_dir_fd=bin_fd)
                stage_created = False
        except Exception:
            if stage_fd is not None:
                os.close(stage_fd)
            if stage_created:
                try:
                    _rmtree_at(bin_fd, stage_name)
                except OSError:
                    pass
            raise

        if verify_volume is not None:
            verify_volume()
        verified_sha, _ = _file_sha256_and_size(final_bin)
        if verified_sha != uv_meta["binary_sha256"]:
            raise ValueError("published uv binary failed post-publish verification")
        return final_bin
    finally:
        if bin_fd is not None:
            os.close(bin_fd)


def _verify_standalone_python(python_exe, supervisor, deadline):
    if not os.path.isfile(python_exe) or (os.path.islink(python_exe) and not os.path.isfile(os.path.realpath(python_exe))):
        raise ValueError("standalone python binary missing: %s" % python_exe)
    env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}
    res = supervisor.run_supervised(
        [
            python_exe,
            "-B",
            "-I",
            "-c",
            "import json, sqlite3, sys; print(json.dumps({'version': list(sys.version_info[:3]), 'sqlite': sqlite3.sqlite_version}))",
        ],
        env=env,
        cwd="/",
        timeout_sec=min(20.0, _remaining_step_budget(deadline, "standalone python verify")),
    )
    if res["returncode"] != 0 or res["timed_out"] or res["interrupted"]:
        raise RuntimeError("standalone python sanity check failed: %s" % (res["stderr"] or res["stdout"]))
    return json.loads(res["stdout"].strip())


def _ensure_python_runtime(work_root, py_meta, supervisor, deadline, *, wr_fd=None, verify_volume=None):
    """Stage, safely extract, verify, and atomically publish `python-build-standalone`."""
    if verify_volume is not None:
        verify_volume()
    py_root = os.path.join(work_root, "python")
    safe_build = re.sub(r"[^A-Za-z0-9._+-]", "_", py_meta["python_build"])
    final_name = "%s-%s" % (safe_build, py_meta["sha256"][:12])
    final_dir = os.path.join(py_root, final_name)
    final_python = os.path.join(final_dir, py_meta["python_relpath"])
    complete_file = os.path.join(final_dir, ".complete.json")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)

    py_root_fd = None
    try:
        if wr_fd is not None:
            py_root_fd = _ensure_rel_dir_under_fd(wr_fd, ("python",), mode=0o755)
        else:
            _ensure_safe_dir(work_root, py_root, mode=0o755, create=True)
            py_root_fd = _open_dir_nofollow(py_root)

        try:
            st_final = os.lstat(final_name, dir_fd=py_root_fd)
        except FileNotFoundError:
            st_final = None
        if st_final is not None:
            if stat.S_ISLNK(st_final.st_mode) or not stat.S_ISDIR(st_final.st_mode):
                raise ValueError("unexpected non-directory at python runtime path: %s" % final_dir)
            if verify_volume is not None:
                verify_volume()
            meta = _read_json_nofollow(complete_file)
            if meta.get("archive_sha256") != py_meta["sha256"] or meta.get("python_build") != py_meta["python_build"]:
                raise ValueError("python runtime marker mismatch at %s" % final_dir)
            _verify_standalone_python(final_python, supervisor, deadline)
            if verify_volume is not None:
                verify_volume()
            return final_dir, final_python

        if verify_volume is not None:
            verify_volume()
        stage_name = ".stage-python-%d-%s" % (os.getpid(), secrets.token_hex(6))
        stage_dir = os.path.join(py_root, stage_name)
        blob_handle = _open_verified_blob(work_root, py_meta["sha256"], py_meta["size"], wr_fd=wr_fd)
        stage_created = False
        stage_fd = None
        try:
            with blob_handle:
                os.mkdir(stage_name, 0o755, dir_fd=py_root_fd)
                stage_created = True
                stage_fd = os.open(stage_name, dir_flags, dir_fd=py_root_fd)
                if verify_volume is not None:
                    verify_volume()
                _safe_extract_tar_gz(None, dest_fd=stage_fd, archive_fileobj=blob_handle)
                if verify_volume is not None:
                    verify_volume()
                stage_python = os.path.join(stage_dir, py_meta["python_relpath"])
                info = _verify_standalone_python(stage_python, supervisor, deadline)
                if verify_volume is not None:
                    verify_volume()
                _atomic_write_json(
                    os.path.join(stage_dir, ".complete.json"),
                    {
                        "schema_version": RUNTIME_COMPLETE_SCHEMA_VERSION,
                        "python_build": py_meta["python_build"],
                        "archive_sha256": py_meta["sha256"],
                        "verified_python": info,
                    },
                    mode=0o644,
                    parent_fd=stage_fd,
                )
                os.close(stage_fd)
                stage_fd = None
                if verify_volume is not None:
                    verify_volume()
                os.rename(stage_name, final_name, src_dir_fd=py_root_fd, dst_dir_fd=py_root_fd)
                stage_created = False
        except Exception:
            if stage_fd is not None:
                os.close(stage_fd)
            if stage_created:
                if supervisor is not None and supervisor.drain_unconfirmed:
                    # Retain the staged interpreter tree while drain is unconfirmed so any surviving
                    # worker keeps its libraries and the operator can inspect/recover it.
                    supervisor.retain_stage_dir(py_root_fd, stage_name, stage_dir)
                else:
                    try:
                        _rmtree_at(py_root_fd, stage_name)
                    except OSError:
                        pass
            raise

        if verify_volume is not None:
            verify_volume()
        _verify_standalone_python(final_python, supervisor, deadline)
        if verify_volume is not None:
            verify_volume()
        return final_dir, final_python
    finally:
        if py_root_fd is not None:
            os.close(py_root_fd)


def _render_activate_script(work_root, stack_id, prelude_text):
    """Render self-contained device-neutral activation script with strict isolation ordering."""
    venv_dir = posixpath.join(work_root, "envs", stack_id, "venv")
    guard_var = "C2KERNEL_PRELUDE_APPLIED_%s" % re.sub(r"[^A-Za-z0-9]", "_", stack_id).upper()
    lines = [
        "# Generated by c2kernel host setup. Self-contained, device-neutral activation.",
        "# Order: (1) isolated HOME/XDG/TMP/UV -> (2) guarded SDK prelude -> (3) venv PATH & scrub.",
        "export C2KERNEL_WORK_ROOT=%s" % shlex.quote(work_root),
        "export C2KERNEL_STACK_ID=%s" % shlex.quote(stack_id),
        "export C2KERNEL_VENV=%s" % shlex.quote(venv_dir),
        "export HOME=%s" % shlex.quote(posixpath.join(work_root, "home")),
        "export XDG_CACHE_HOME=%s" % shlex.quote(posixpath.join(work_root, "cache", "xdg")),
        "export XDG_CONFIG_HOME=%s" % shlex.quote(posixpath.join(work_root, "home", ".config")),
        "export XDG_DATA_HOME=%s" % shlex.quote(posixpath.join(work_root, "home", ".local", "share")),
        "export TMPDIR=${C2KERNEL_TMP_DIR:-%s}" % shlex.quote(posixpath.join(work_root, "tmp")),
        "export UV_CACHE_DIR=%s" % shlex.quote(posixpath.join(work_root, "cache", "uv")),
        "export UV_NO_CONFIG=1",
        "export UV_OFFLINE=1",
        "export UV_PYTHON_DOWNLOADS=never",
        "export PYTHONNOUSERSITE=1",
        "export PYTHONDONTWRITEBYTECODE=1",
        "",
        'if [ -z "${%s:-}" ]; then' % guard_var,
        prelude_text.rstrip("\n"),
        "  export %s=1" % guard_var,
        "fi",
        "",
        "unset PYTHONPATH PYTHONHOME CONDA_PREFIX CONDA_DEFAULT_ENV CONDA_SHLVL _CE_CONDA _CE_M",
        "export VIRTUAL_ENV=%s" % shlex.quote(venv_dir),
        'export PATH=%s:"$PATH"' % shlex.quote(posixpath.join(venv_dir, "bin")),
        "",
    ]
    return "\n".join(lines)


def _run_smoke(
    work_root,
    stack_id,
    python_runtime_dir,
    req_tmp_dir,
    target_devices,
    preflight,
    visibility_env_vars,
    supervisor,
    deadline,
):
    stack_dir = os.path.join(work_root, "envs", stack_id)
    activate_path = os.path.join(stack_dir, "activate-c2kernel.sh")
    smoke_path = os.path.join(stack_dir, "smoke.py")
    venv_python = os.path.join(stack_dir, "venv", "bin", "python")
    smoke_tmp = os.path.join(req_tmp_dir, "smoke-work")
    os.makedirs(smoke_tmp, mode=0o700, exist_ok=True)
    result_file = os.path.join(smoke_tmp, "smoke-result.json")

    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "C2KERNEL_WORK_ROOT": work_root,
        "C2KERNEL_STACK_DIR": stack_dir,
        "C2KERNEL_TMP_DIR": smoke_tmp,
        "C2KERNEL_STANDALONE_PYTHON_DIR": python_runtime_dir,
        "C2KERNEL_TARGET_DEVICES": ",".join(str(d) for d in sorted(target_devices)),
        "C2KERNEL_SMOKE_RESULT_FILE": result_file,
        "C2KERNEL_PREFLIGHT_PHYS_TO_LOGICAL": json.dumps(
            preflight.get("physical_to_logical") or {}, ensure_ascii=False, sort_keys=True
        ),
        "C2KERNEL_PREFLIGHT_DEVICE_TOPOLOGY": json.dumps(
            preflight.get("device_topology") or {}, ensure_ascii=False, sort_keys=True
        ),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for key in ("LD_LIBRARY_PATH",) + tuple(visibility_env_vars):
        if key in os.environ:
            env[key] = os.environ[key]

    cmd = ". %s && exec %s -B %s" % (
        shlex.quote(activate_path),
        shlex.quote(venv_python),
        shlex.quote(smoke_path),
    )
    res = supervisor.run_supervised(
        ["/bin/sh", "-c", cmd],
        env=env,
        cwd=smoke_tmp,
        timeout_sec=_remaining_step_budget(deadline, "smoke"),
    )
    if res["timed_out"] or res["interrupted"] or res["returncode"] != 0:
        raise RuntimeError(
            "smoke failed (rc=%s, timed_out=%s, interrupted=%s): %s"
            % (res["returncode"], res["timed_out"], res["interrupted"], (res["stderr"] or res["stdout"])[:2000])
        )

    if os.path.lexists(result_file):
        try:
            parsed = _read_json_nofollow(result_file)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            raise RuntimeError("smoke result file invalid JSON: %s" % error)
    else:
        stdout = res["stdout"].strip()
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError("smoke emitted invalid JSON: %s (stdout=%r)" % (error, stdout[:500]))

    if not isinstance(parsed, dict) or not parsed.get("ok"):
        raise RuntimeError("smoke reported failure: %s" % json.dumps(parsed, ensure_ascii=False)[:1000])
    verified = parsed.get("verified_devices")
    if not isinstance(verified, list) or sorted(verified) != sorted(target_devices):
        raise RuntimeError(
            "smoke verified_devices=%r does not match target_devices=%r" % (verified, sorted(target_devices))
        )
    return parsed


def _verify_installed_packages(venv_python, expected_wheels, supervisor, deadline):
    check_code = (
        "import importlib.metadata, json; "
        "print(json.dumps({d.metadata['Name']: d.version for d in importlib.metadata.distributions()}))"
    )
    res = supervisor.run_supervised(
        [venv_python, "-B", "-I", "-c", check_code],
        env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"},
        cwd="/",
        timeout_sec=min(30.0, _remaining_step_budget(deadline, "verify installed packages")),
    )
    if res["returncode"] != 0 or res["timed_out"] or res["interrupted"]:
        raise RuntimeError("failed to enumerate installed packages: %s" % (res["stderr"] or res["stdout"]))
    installed_raw = json.loads(res["stdout"].strip())
    installed = {_canonicalize_dist_name(k): v for k, v in installed_raw.items()}
    expected = {_canonicalize_dist_name(w["name"]): w["version"] for w in expected_wheels}
    if installed != expected:
        missing = sorted(set(expected) - set(installed))
        extra = sorted(set(installed) - set(expected))
        mismatched = sorted(k for k in (set(expected) & set(installed)) if expected[k] != installed[k])
        raise RuntimeError(
            "installed distribution mismatch (missing=%s, extra=%s, version_mismatch=%s)"
            % (missing, extra, mismatched)
        )


def _decode_record_sha256(hash_field):
    if not hash_field or not hash_field.startswith("sha256="):
        return None
    b64 = hash_field.split("sha256=", 1)[1]
    b64 += "=" * (-len(b64) % 4)
    try:
        return base64.urlsafe_b64decode(b64).hex()
    except Exception:
        return None


def _verify_overlay_wheel_files(venv_dir, venv_python, find_links_dir, overlay_wheels, supervisor, deadline):
    """Verify every non-dist-info file from `overlay_wheels` matches exact installed SHA-256 and size."""
    if not overlay_wheels:
        return
    res = supervisor.run_supervised(
        [venv_python, "-B", "-I", "-c", "import json, sysconfig; print(json.dumps(sysconfig.get_paths()))"],
        env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"},
        cwd="/",
        timeout_sec=min(20.0, _remaining_step_budget(deadline, "query venv site paths")),
    )
    if res["returncode"] != 0 or res["timed_out"] or res["interrupted"]:
        raise RuntimeError("failed to query venv sysconfig paths: %s" % (res["stderr"] or res["stdout"]))
    paths = json.loads(res["stdout"].strip())
    purelib = os.path.realpath(paths["purelib"])
    platlib = os.path.realpath(paths["platlib"])
    venv_real = os.path.realpath(venv_dir)
    if not _is_within(purelib, venv_real) or not _is_within(platlib, venv_real):
        raise RuntimeError("venv site-packages escapes venv_dir")

    expected_files = {}
    for ow in overlay_wheels:
        whl_path = os.path.join(find_links_dir, ow["filename"])
        with zipfile.ZipFile(whl_path, "r") as zf:
            names = zf.namelist()
            wheel_meta_names = [n for n in names if n.endswith(".dist-info/WHEEL")]
            if len(wheel_meta_names) != 1:
                raise RuntimeError("overlay wheel missing unique .dist-info/WHEEL: %s" % ow["filename"])
            dist_info_prefix = wheel_meta_names[0].rsplit("/", 1)[0] + "/"
            wheel_meta_text = zf.read(wheel_meta_names[0]).decode("utf-8", errors="replace")
            is_purelib = True
            for line in wheel_meta_text.splitlines():
                if line.lower().startswith("root-is-purelib:"):
                    is_purelib = line.split(":", 1)[1].strip().lower() == "true"
                    break
            target_root = purelib if is_purelib else platlib

            record_map = {}
            rec_name = dist_info_prefix + "RECORD"
            if rec_name in names:
                for row in csv.reader(io.StringIO(zf.read(rec_name).decode("utf-8", errors="replace"))):
                    if len(row) >= 3 and row[0] and not row[0].startswith(dist_info_prefix):
                        rec_sha = _decode_record_sha256(row[1])
                        try:
                            rec_sz = int(row[2]) if row[2] else None
                        except ValueError:
                            rec_sz = None
                        if rec_sha is not None and rec_sz is not None:
                            record_map[row[0]] = (rec_sha, rec_sz)

            for info in zf.infolist():
                if info.is_dir() or info.filename.startswith(dist_info_prefix):
                    continue
                rel = info.filename
                if rel.startswith("/") or ".." in rel.split("/") or "\x00" in rel:
                    raise RuntimeError("unsafe path in overlay wheel %s: %r" % (ow["filename"], rel))
                if ".data/" in rel:
                    raise RuntimeError("unsupported .data/ entry in overlay wheel %s: %r" % (ow["filename"], rel))
                rec_entry = record_map.get(rel)
                if rec_entry is not None and rec_entry[1] == info.file_size:
                    exp_sha, exp_size = rec_entry
                else:
                    h = hashlib.sha256()
                    sz = 0
                    with zf.open(info, "r") as member_f:
                        while True:
                            chunk = member_f.read(1024 * 1024)
                            if not chunk:
                                break
                            h.update(chunk)
                            sz += len(chunk)
                    exp_sha, exp_size = h.hexdigest(), sz
                expected_files[(target_root, rel)] = (exp_sha, exp_size)

    for (target_root, rel), (exp_sha, exp_size) in sorted(expected_files.items()):
        _remaining_step_budget(deadline, "verify overlay wheel files")
        full_path = os.path.join(target_root, rel)
        _assert_no_symlink_components(venv_real, full_path)
        if not _is_within(os.path.realpath(full_path), venv_real):
            raise RuntimeError("installed overlay file escapes venv: %s" % rel)
        try:
            actual_sha, actual_size = _file_sha256_and_size(full_path)
        except (OSError, ValueError) as error:
            raise RuntimeError("overlay file missing or unreadable (%s): %s" % (rel, error))
        if actual_size != exp_size or actual_sha != exp_sha:
            raise RuntimeError(
                "overlay file digest mismatch for %s (expected %s/%d, got %s/%d)"
                % (rel, exp_sha[:12], exp_size, actual_sha[:12], actual_size)
            )


def _cmd_inspect(payload):
    work_root = posixpath.normpath(payload["work_root"])
    stack_id = _require_identifier(payload["stack_id"], "stack_id")
    visibility_vars = _validate_visibility_env_vars(payload.get("visibility_env_vars", []))
    check_blobs = bool(payload.get("check_blobs", True))

    wr_status, wr_detail = _inspect_work_root_marker(work_root)
    disk = _disk_stats_for_path(work_root)
    preflight = _run_preflight_script(
        payload["preflight_script"],
        {
            "mode": "inspect",
            "locked": False,
            "work_root": work_root,
            "disk": disk,
            "configured_devices": payload.get("devices"),
        },
        visibility_env_vars=visibility_vars,
    )
    resolved_devices = preflight.get("resolved_devices") or []
    state_status, state_data = _inspect_stack_state(work_root, stack_id) if wr_status == "valid" else ("missing", None)
    ready_match = (
        wr_status == "valid"
        and bool(preflight.get("preflight_ok"))
        and state_status == "present"
        and _is_ready_match(
            work_root,
            stack_id,
            state_data,
            payload["recipe_sha256"],
            preflight.get("stable_host_facts", {}),
            resolved_devices,
        )
    )
    same_recipe_drift_candidate = (
        wr_status == "valid"
        and not ready_match
        and state_status == "present"
        and isinstance(state_data, dict)
        and state_data.get("status") == "ready"
        and state_data.get("recipe_sha256") == payload["recipe_sha256"]
        and _verify_managed_stack_layout(work_root, stack_id, state_data.get("python_runtime_dir"))
    )

    skip_blob_scan = (
        (not check_blobs)
        or ready_match
        or same_recipe_drift_candidate
        or (state_status in ("malformed", "unrecognized_nonempty", "invalid_dir", "inaccessible"))
        or (isinstance(state_data, dict) and state_data.get("status") == "building")
    )
    required = payload.get("required_artifacts", [])
    if skip_blob_scan:
        present, missing = [], []
    elif wr_status == "valid":
        present, missing = _inspect_cached_blobs(work_root, required)
    else:
        present, missing = [], [item["sha256"] for item in required]

    return {
        "ok": True,
        "work_root": work_root,
        "work_root_status": wr_status,
        "work_root_detail": wr_detail if wr_status != "valid" else None,
        "disk": disk,
        "preflight": preflight,
        "preflight_ok": bool(preflight.get("preflight_ok")),
        "resolved_devices": resolved_devices,
        "state_status": state_status,
        "state": state_data if state_status == "present" else None,
        "state_request_id": state_data.get("request_id") if isinstance(state_data, dict) else None,
        "verified_ready_matches": ready_match,
        "same_recipe_drift_candidate": same_recipe_drift_candidate,
        "present_digests": present,
        "missing_digests": missing,
    }


def _cmd_adopt(payload):
    marker = _adopt_work_root(
        payload["work_root"],
        payload["request_id"],
        expected_mountpoint=payload.get("expected_mountpoint"),
        expected_fstype=payload.get("expected_fstype"),
        expected_mount_dev=payload.get("expected_mount_dev"),
        expected_mount_ino=payload.get("expected_mount_ino"),
        expected_anchor_path=payload.get("expected_anchor_path"),
        expected_anchor_dev=payload.get("expected_anchor_dev"),
        expected_anchor_ino=payload.get("expected_anchor_ino"),
    )
    return {"ok": True, "marker": marker}


def _cmd_receive_blob(
    work_root,
    digest,
    expected_size,
    *,
    expected_mountpoint=None,
    expected_fstype=None,
    expected_mount_dev=None,
    expected_mount_ino=None,
    expected_anchor_path=None,
    expected_anchor_dev=None,
    expected_anchor_ino=None,
):
    norm_root = posixpath.normpath(work_root)
    if not SHA256_RE.fullmatch(digest):
        return {"ok": False, "reason": "invalid_digest", "error": "invalid sha256 digest"}
    if expected_size <= 0:
        return {"ok": False, "reason": "invalid_size", "error": "expected size must be positive"}

    wr_status, wr_detail = _inspect_work_root_marker(norm_root)
    if wr_status != "valid":
        return {"ok": False, "reason": "invalid_work_root", "error": "%s: %s" % (wr_status, wr_detail)}

    cache_dir = os.path.join(norm_root, "wheels", "sha256")
    vol_kw = {
        "expected_mountpoint": expected_mountpoint,
        "expected_fstype": expected_fstype,
        "expected_mount_dev": expected_mount_dev,
        "expected_mount_ino": expected_mount_ino,
        "expected_anchor_path": expected_anchor_path,
        "expected_anchor_dev": expected_anchor_dev,
        "expected_anchor_ino": expected_anchor_ino,
    }
    try:
        dir_fd = _open_verified_dir_chain(cache_dir, create=True, mode=0o700, **vol_kw)
    except (OSError, ValueError) as error:
        return {"ok": False, "reason": "invalid_cache_dir", "error": str(error)}

    tmp_name = ".tmp.%s.%d.%s" % (digest[:12], os.getpid(), secrets.token_hex(6))
    fd = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        hasher = hashlib.sha256()
        received = 0
        with os.fdopen(fd, "wb") as out_f:
            fd = None
            while True:
                chunk = sys.stdin.buffer.read(1024 * 1024)
                if not chunk:
                    break
                received += len(chunk)
                if received > expected_size:
                    return {
                        "ok": False,
                        "reason": "size_mismatch",
                        "error": "received more than expected %d bytes" % expected_size,
                    }
                out_f.write(chunk)
                hasher.update(chunk)
            out_f.flush()
            os.fsync(out_f.fileno())
            os.fchmod(out_f.fileno(), 0o600)

        if received != expected_size:
            return {
                "ok": False,
                "reason": "size_mismatch",
                "error": "expected %d bytes, got %d" % (expected_size, received),
            }
        actual_sha = hasher.hexdigest()
        if actual_sha != digest:
            return {
                "ok": False,
                "reason": "digest_mismatch",
                "error": "expected sha256 %s, got %s" % (digest, actual_sha),
            }

        try:
            os.link(tmp_name, digest, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            return {"ok": True, "published": "created", "digest": digest, "size": expected_size}
        except FileExistsError:
            win_sha, win_size = _file_sha256_and_size(digest, dir_fd=dir_fd)
            if win_sha != digest or win_size != expected_size:
                return {
                    "ok": False,
                    "reason": "cache_conflict",
                    "error": "existing file at %s does not match digest/size" % os.path.join(cache_dir, digest),
                }
            return {"ok": True, "published": "reused", "digest": digest, "size": expected_size}
    except OSError as error:
        reason = "enospc" if error.errno == errno.ENOSPC else "io_error"
        return {"ok": False, "reason": reason, "error": str(error)}
    except ValueError as error:
        return {"ok": False, "reason": "validation_error", "error": str(error)}
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        os.close(dir_fd)


def _check_pyvenv_isolated(venv_dir):
    pyvenv_cfg = os.path.join(venv_dir, "pyvenv.cfg")
    with open(pyvenv_cfg, "r", encoding="utf-8") as handle:
        kv = {}
        for line in handle:
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip().lower()] = v.strip().lower()
    if kv.get("include-system-site-packages", "false") != "false":
        raise RuntimeError("venv isolation violation: include-system-site-packages is not false")


def _build_and_sync_venv(
    work_root,
    stack_dir,
    req_tmp_dir,
    uv_bin,
    standalone_python,
    wheels,
    post_sync_overlays,
    payload,
    supervisor,
    deadline,
    *,
    stack_dir_fd=None,
    verify_volume=None,
):
    if verify_volume is not None:
        verify_volume()
    find_links_dir = os.path.join(req_tmp_dir, "find-links")
    os.makedirs(find_links_dir, mode=0o700, exist_ok=True)
    wheels_by_name = {}
    for w in wheels:
        canon = _canonicalize_dist_name(w["name"])
        wheels_by_name[canon] = w
        src_blob = os.path.join(work_root, "wheels", "sha256", w["sha256"])
        os.link(src_blob, os.path.join(find_links_dir, w["filename"]))

    overlay_order = []
    overlay_set = set()
    for raw_ov in post_sync_overlays or []:
        canon = _canonicalize_dist_name(raw_ov)
        if canon not in wheels_by_name:
            raise ValueError("post_sync_overlays entry missing from wheels: %s" % canon)
        if canon in overlay_set:
            raise ValueError("duplicate post_sync_overlays entry: %s" % canon)
        overlay_set.add(canon)
        overlay_order.append(wheels_by_name[canon])

    base_wheels = [w for w in wheels if _canonicalize_dist_name(w["name"]) not in overlay_set]

    if verify_volume is not None:
        verify_volume()
    venv_dir = os.path.join(stack_dir, "venv")
    if os.path.lexists(venv_dir):
        if os.path.islink(venv_dir):
            os.unlink(venv_dir)
        else:
            shutil.rmtree(venv_dir)

    project_dir = os.path.join(stack_dir, "project")
    if stack_dir_fd is not None:
        project_fd = _ensure_rel_dir_under_fd(stack_dir_fd, ("project",), mode=0o755)
        try:
            for fname, fkey in (
                ("pyproject.toml", "pyproject_text"),
                ("uv.lock", "lock_text"),
                ("install-plan.json", "install_plan_text"),
            ):
                _atomic_write_bytes_anchored(
                    project_dir,
                    fname,
                    payload[fkey].encode("utf-8"),
                    mode=0o644,
                    pre_replace_check=verify_volume,
                    parent_fd=project_fd,
                )
        finally:
            os.close(project_fd)
    else:
        _ensure_safe_dir(work_root, project_dir, mode=0o755, create=True)
        _write_text_atomic(os.path.join(project_dir, "pyproject.toml"), payload["pyproject_text"], mode=0o644)
        _write_text_atomic(os.path.join(project_dir, "uv.lock"), payload["lock_text"], mode=0o644)
        _write_text_atomic(os.path.join(project_dir, "install-plan.json"), payload["install_plan_text"], mode=0o644)

    uv_cache = os.path.join(work_root, "cache", "uv")
    uv_env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": os.path.join(work_root, "home"),
        "XDG_CACHE_HOME": os.path.join(work_root, "cache", "xdg"),
        "TMPDIR": req_tmp_dir,
        "UV_CACHE_DIR": uv_cache,
        "UV_NO_CONFIG": "1",
        "UV_OFFLINE": "1",
        "UV_PYTHON_DOWNLOADS": "never",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    uv_base = [uv_bin, "--no-config", "--offline", "--no-python-downloads", "--cache-dir", uv_cache]

    if verify_volume is not None:
        verify_volume()
    venv_res = supervisor.run_supervised(
        uv_base + ["venv", "--no-project", "--python", standalone_python, venv_dir],
        env=uv_env,
        cwd=req_tmp_dir,
        timeout_sec=_remaining_step_budget(deadline, "uv venv"),
    )
    if verify_volume is not None:
        verify_volume()
    if venv_res["returncode"] != 0 or venv_res["timed_out"] or venv_res["interrupted"]:
        raise RuntimeError("uv venv failed: %s" % (venv_res["stderr"] or venv_res["stdout"]))
    _check_pyvenv_isolated(venv_dir)

    venv_python = os.path.join(venv_dir, "bin", "python")
    if base_wheels:
        base_req_lines = [
            "%s==%s --hash=sha256:%s\n" % (w["name"], w["version"], w["sha256"]) for w in base_wheels
        ]
        locked_req_path = os.path.join(req_tmp_dir, "locked-requirements.txt")
        _write_text_atomic(locked_req_path, "".join(base_req_lines), mode=0o644)
        if verify_volume is not None:
            verify_volume()
        sync_res = supervisor.run_supervised(
            uv_base
            + [
                "pip",
                "sync",
                "--python",
                venv_python,
                "--no-index",
                "--require-hashes",
                "--no-build",
                "--find-links",
                find_links_dir,
                locked_req_path,
            ],
            env=uv_env,
            cwd=req_tmp_dir,
            timeout_sec=_remaining_step_budget(deadline, "uv pip sync"),
        )
        if verify_volume is not None:
            verify_volume()
        if sync_res["returncode"] != 0 or sync_res["timed_out"] or sync_res["interrupted"]:
            raise RuntimeError("uv pip sync failed: %s" % (sync_res["stderr"] or sync_res["stdout"]))

    for idx, ow in enumerate(overlay_order):
        ov_req_path = os.path.join(req_tmp_dir, "overlay-%d-requirements.txt" % idx)
        _write_text_atomic(
            ov_req_path,
            "%s==%s --hash=sha256:%s\n" % (ow["name"], ow["version"], ow["sha256"]),
            mode=0o644,
        )
        if verify_volume is not None:
            verify_volume()
        ov_res = supervisor.run_supervised(
            uv_base
            + [
                "pip",
                "install",
                "--python",
                venv_python,
                "--no-deps",
                "--no-index",
                "--require-hashes",
                "--no-build",
                "--find-links",
                find_links_dir,
                "-r",
                ov_req_path,
            ],
            env=uv_env,
            cwd=req_tmp_dir,
            timeout_sec=_remaining_step_budget(deadline, "uv pip overlay install %s" % ow["name"]),
        )
        if verify_volume is not None:
            verify_volume()
        if ov_res["returncode"] != 0 or ov_res["timed_out"] or ov_res["interrupted"]:
            raise RuntimeError(
                "uv pip overlay install (%s) failed: %s" % (ow["name"], ov_res["stderr"] or ov_res["stdout"])
            )

    if verify_volume is not None:
        verify_volume()
    check_res = supervisor.run_supervised(
        uv_base + ["pip", "check", "--python", venv_python],
        env=uv_env,
        cwd=req_tmp_dir,
        timeout_sec=_remaining_step_budget(deadline, "uv pip check"),
    )
    if verify_volume is not None:
        verify_volume()
    if check_res["returncode"] != 0 or check_res["timed_out"] or check_res["interrupted"]:
        raise RuntimeError("uv pip check failed: %s" % (check_res["stderr"] or check_res["stdout"]))

    _verify_installed_packages(venv_python, wheels, supervisor, deadline)
    if verify_volume is not None:
        verify_volume()
    _verify_overlay_wheel_files(venv_dir, venv_python, find_links_dir, overlay_order, supervisor, deadline)
    if verify_volume is not None:
        verify_volume()


def _remove_req_tmp_strict(req_tmp_dir):
    """Remove request scratch directory without ignoring errors and verify confirmed ENOENT."""
    try:
        os.lstat(req_tmp_dir)
    except FileNotFoundError:
        return
    # Any non-ENOENT OSError (e.g. EACCES on tmp parent) propagates instead of treating workspace as absent.
    shutil.rmtree(req_tmp_dir)
    try:
        os.lstat(req_tmp_dir)
    except FileNotFoundError:
        return
    raise OSError("failed to remove request workspace: %s" % req_tmp_dir)


def _open_pinned_stack_dir_fd(wr_fd, stack_id, *, create=False):
    """Open (and optionally create) `envs/<stack_id>` strictly relative to the pinned `wr_fd`."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    wr_dev = os.fstat(wr_fd).st_dev
    envs_fd = None
    stack_fd = None
    try:
        envs_created = False
        try:
            envs_fd = os.open("envs", dir_flags, dir_fd=wr_fd)
        except FileNotFoundError:
            if not create:
                raise
            try:
                os.mkdir("envs", 0o700, dir_fd=wr_fd)
                envs_created = True
            except FileExistsError:
                envs_created = False
            envs_fd = os.open("envs", dir_flags, dir_fd=wr_fd)
        st_envs = os.fstat(envs_fd)
        if not stat.S_ISDIR(st_envs.st_mode) or (stat.S_IMODE(st_envs.st_mode) & stat.S_IWOTH):
            raise ValueError("envs directory invalid or world-writable")
        if st_envs.st_dev != wr_dev:
            raise ValueError("envs directory crossed filesystem boundary")
        if envs_created and hasattr(os, "getuid") and st_envs.st_uid == os.getuid():
            os.fchmod(envs_fd, 0o700)

        stack_created = False
        try:
            stack_fd = os.open(stack_id, dir_flags, dir_fd=envs_fd)
        except FileNotFoundError:
            if not create:
                raise
            try:
                os.mkdir(stack_id, 0o755, dir_fd=envs_fd)
                stack_created = True
            except FileExistsError:
                stack_created = False
            stack_fd = os.open(stack_id, dir_flags, dir_fd=envs_fd)
        st_stack = os.fstat(stack_fd)
        if not stat.S_ISDIR(st_stack.st_mode) or (stat.S_IMODE(st_stack.st_mode) & stat.S_IWOTH):
            raise ValueError("stack directory invalid or world-writable")
        if st_stack.st_dev != wr_dev:
            raise ValueError("stack directory crossed filesystem boundary")
        if stack_created and hasattr(os, "getuid") and st_stack.st_uid == os.getuid():
            os.fchmod(stack_fd, 0o755)
        result_fd = stack_fd
        stack_fd = None
        return result_fd
    finally:
        if stack_fd is not None:
            os.close(stack_fd)
        if envs_fd is not None:
            os.close(envs_fd)


def _publish_building_transition(
    state_path,
    *,
    stack_id,
    stack_version,
    recipe_sha256,
    lock_sha256,
    request_id,
    proc_root,
    supervisor,
    deadline,
    stage,
    parent_fd=None,
    verify_volume=None,
):
    """Prepare the durable `building` record and verify cancellation/deadline/volume right before atomic replace."""
    building_state = {
        "schema_version": STATE_SCHEMA_VERSION,
        "status": "building",
        "stack_id": stack_id,
        "stack_version": stack_version,
        "recipe_sha256": recipe_sha256,
        "lock_sha256": lock_sha256,
        "request_id": request_id,
        "supervisor_pid": os.getpid(),
        "supervisor_start_time": _read_self_start_time(proc_root=proc_root),
        "boot_id": _read_boot_id(proc_root=proc_root),
        "updated_at": _utc_now(),
    }

    def _guard():
        # Verify volume FIRST (may perform filesystem I/O), then check interruption & deadline
        # as the final gate immediately before atomic `os.replace`.
        if verify_volume is not None:
            verify_volume()
        _check_not_expired_or_interrupted(supervisor, deadline, stage)

    _atomic_write_json(
        state_path,
        building_state,
        mode=0o644,
        pre_replace_check=_guard,
        parent_fd=parent_fd,
    )


def _cmd_apply_core(payload, *, proc_root="/proc", hold_unconfirmed=False):
    work_root = posixpath.normpath(payload["work_root"])
    stack_id = _require_identifier(payload["stack_id"], "stack_id")
    request_id = _require_request_id(payload["request_id"], "request_id")
    visibility_vars = _validate_visibility_env_vars(payload.get("visibility_env_vars", []))
    vol_kw = {
        "expected_mountpoint": payload.get("expected_mountpoint"),
        "expected_fstype": payload.get("expected_fstype"),
        "expected_mount_dev": payload.get("expected_mount_dev"),
        "expected_mount_ino": payload.get("expected_mount_ino"),
        "expected_anchor_path": payload.get("expected_anchor_path"),
        "expected_anchor_dev": payload.get("expected_anchor_dev"),
        "expected_anchor_ino": payload.get("expected_anchor_ino"),
    }

    recipe_sha256 = payload["recipe_sha256"]
    lock_sha256 = payload["lock_sha256"]
    stack_version = payload["stack_version"]
    configured_devices = payload.get("devices")
    uv_meta = payload["uv_artifact"]
    py_meta = payload["python_artifact"]
    wheels = payload["wheels"]
    post_sync_overlays = payload.get("post_sync_overlays") or []
    timeout_sec = float(payload.get("timeout_sec", 600))
    drain_timeout_sec = float(payload.get("drain_timeout_sec", 15.0))
    required_margin_bytes = int(
        payload.get("min_free_bytes")
        if payload.get("min_free_bytes") is not None
        else _default_margin_bytes(uv_meta, py_meta, wheels)
    )
    deadline = time.monotonic() + timeout_sec

    try:
        _verify_expected_mount(work_root, **vol_kw)
    except ValueError as mount_err:
        return (
            {
                "status": "failed",
                "reason": "invalid_work_root",
                "error": str(mount_err),
                "request_id": request_id,
                "persisted_state_status": None,
            },
            None,
        )

    wr_status, wr_detail = _inspect_work_root_marker(work_root)
    if wr_status in ("missing_root", "empty_root"):
        # Verify host preflight (including backing mountpoint check) and deadline BEFORE adopting work_root!
        try:
            _remaining_step_budget(deadline, "pre-adoption preflight")
            pre_disk = _disk_stats_for_path(work_root)
            pre_check = _run_preflight_script(
                payload["preflight_script"],
                {
                    "mode": "discover",
                    "locked": False,
                    "work_root": work_root,
                    "disk": pre_disk,
                    "configured_devices": configured_devices,
                },
                visibility_env_vars=visibility_vars,
                deadline=deadline,
            )
            if not pre_check.get("preflight_ok"):
                return (
                    {
                        "status": "failed",
                        "reason": "preflight_failed",
                        "error": pre_check.get("error", "preflight failed before work_root adoption"),
                        "preflight": pre_check,
                        "disk": pre_disk,
                        "request_id": request_id,
                        "persisted_state_status": None,
                    },
                    None,
                )
            _remaining_step_budget(deadline, "work_root adoption")
            _adopt_work_root(work_root, request_id, **vol_kw)
        except TimeoutError as error:
            return (
                {
                    "status": "failed",
                    "reason": "timeout",
                    "error": str(error),
                    "request_id": request_id,
                    "persisted_state_status": None,
                },
                None,
            )
        except Exception as error:
            return (
                {
                    "status": "failed",
                    "reason": "invalid_work_root",
                    "error": str(error),
                    "request_id": request_id,
                    "persisted_state_status": None,
                },
                None,
            )
    elif wr_status != "valid":
        return (
            {
                "status": "failed",
                "reason": "invalid_work_root",
                "error": "%s: %s" % (wr_status, wr_detail),
                "request_id": request_id,
                "persisted_state_status": None,
            },
            None,
        )

    # Pin the verified work_root directory fd BEFORE creating locks or any managed files,
    # and retain it through Phase B so locks and state publications stay bound to the verified volume.
    try:
        wr_fd = _open_verified_dir_chain(work_root, create=False, **vol_kw)
    except (OSError, ValueError) as mount_err:
        return (
            {
                "status": "failed",
                "reason": "invalid_work_root",
                "error": str(mount_err),
                "request_id": request_id,
                "persisted_state_status": None,
            },
            None,
        )
    pinned_st = os.fstat(wr_fd)
    pinned_dev = pinned_st.st_dev
    pinned_ino = pinned_st.st_ino

    def _verify_pinned_work_root():
        st_now = os.lstat(work_root)
        if stat.S_ISLNK(st_now.st_mode) or not stat.S_ISDIR(st_now.st_mode):
            raise ValueError("work_root pathname is no longer a non-symlink directory: %s" % work_root)
        if st_now.st_dev != pinned_dev or st_now.st_ino != pinned_ino:
            raise ValueError(
                "work_root pathname %s no longer resolves to pinned volume/inode (expected %d:%d, got %d:%d)"
                % (work_root, pinned_dev, pinned_ino, st_now.st_dev, st_now.st_ino)
            )
        return _verify_expected_mount(work_root, dir_fd=wr_fd, **vol_kw)

    def _pre_replace_guard(stage):
        def _guard():
            _verify_pinned_work_root()
            _check_not_expired_or_interrupted(supervisor, deadline, stage)

        return _guard

    supervisor = _Supervisor(work_root, work_root_fd=wr_fd, proc_root=proc_root, drain_timeout_sec=drain_timeout_sec)
    supervisor.install_signal_handlers()
    req_tmp_dir = os.path.join(work_root, "tmp", request_id)
    created_req_tmp = False
    mutated = False
    stack_dir = os.path.join(work_root, "envs", stack_id)
    state_path = os.path.join(stack_dir, "state.json")
    stack_dir_fd = None
    last_committed_state_status = None
    state_write_error_pre = None

    try:
        # 1. Acquire locks/env FIRST (non-blocking LOCK_EX, strictly relative to pinned wr_fd).
        try:
            supervisor.acquire_env_lock()
        except BlockingIOError:
            return (
                {
                    "status": "busy",
                    "reason": "lock_busy",
                    "error": "locks/env is held by an active eval or setup",
                    "request_id": request_id,
                    "persisted_state_status": None,
                },
                supervisor,
            )

        # Read existing stack state immediately under env lock so pre-mutation timeouts report accurate state.
        early_status, early_data = _inspect_stack_state(work_root, stack_id)
        last_committed_state_status = early_data.get("status") if isinstance(early_data, dict) else (
            "malformed" if early_status == "malformed" else None
        )

        # Determine target physical devices before taking device locks.
        if configured_devices is not None:
            target_devices = sorted(set(configured_devices))
        else:
            _check_not_expired_or_interrupted(supervisor, deadline, "device discovery")
            disc_disk = _verify_pinned_work_root()
            disc = _run_preflight_script(
                payload["preflight_script"],
                {
                    "mode": "discover",
                    "locked": False,
                    "work_root": work_root,
                    "disk": disc_disk,
                    "configured_devices": None,
                },
                visibility_env_vars=visibility_vars,
                supervisor=supervisor,
                deadline=deadline,
            )
            _verify_pinned_work_root()
            if not disc.get("preflight_ok") or not disc.get("resolved_devices"):
                return (
                    {
                        "status": "failed",
                        "reason": "preflight_failed",
                        "error": disc.get("error", "unable to discover single physical device"),
                        "preflight": disc,
                        "request_id": request_id,
                        "persisted_state_status": last_committed_state_status,
                    },
                    supervisor,
                )
            target_devices = sorted(set(disc["resolved_devices"]))

        # 2. Acquire locks/device-<N> in ascending physical ID order (strictly relative to pinned wr_fd).
        try:
            supervisor.acquire_device_locks(target_devices)
        except BlockingIOError:
            return (
                {
                    "status": "busy",
                    "reason": "lock_busy",
                    "error": "device lock busy for devices %s" % target_devices,
                    "request_id": request_id,
                    "persisted_state_status": last_committed_state_status,
                },
                supervisor,
            )

        # 3. Under all locks: inspect existing state, verify pinned volume before & after locked preflight.
        state_status, state_data = _inspect_stack_state(work_root, stack_id)
        last_committed_state_status = state_data.get("status") if isinstance(state_data, dict) else (
            "malformed" if state_status == "malformed" else None
        )
        _check_not_expired_or_interrupted(supervisor, deadline, "locked preflight")
        disk = _verify_pinned_work_root()
        preflight = _run_preflight_script(
            payload["preflight_script"],
            {
                "mode": "apply",
                "locked": True,
                "work_root": work_root,
                "disk": disk,
                "configured_devices": target_devices,
            },
            visibility_env_vars=visibility_vars,
            supervisor=supervisor,
            deadline=deadline,
        )
        disk = _verify_pinned_work_root()

        if not preflight.get("preflight_ok"):
            return (
                {
                    "status": "failed",
                    "reason": "preflight_failed",
                    "error": preflight.get("error", "preflight failed under lock"),
                    "preflight": preflight,
                    "disk": disk,
                    "request_id": request_id,
                    "persisted_state_status": last_committed_state_status,
                },
                supervisor,
            )
        occupancy = preflight.get("occupancy", "unknown")
        if occupancy == "occupied":
            return (
                {
                    "status": "busy",
                    "reason": "device_occupied",
                    "error": preflight.get("occupancy_detail", "accelerator occupied by external process"),
                    "preflight": preflight,
                    "request_id": request_id,
                    "persisted_state_status": last_committed_state_status,
                },
                supervisor,
            )
        if occupancy != "idle":
            return (
                {
                    "status": "failed",
                    "reason": "occupancy_unknown",
                    "error": preflight.get("occupancy_detail", "unable to confirm device idleness"),
                    "preflight": preflight,
                    "request_id": request_id,
                    "persisted_state_status": last_committed_state_status,
                },
                supervisor,
            )

        stable_facts = preflight.get("stable_host_facts", {})

        # 4. Fail closed on malformed/unrecognized stack dir or abandoned building state.
        if state_status == "malformed":
            return (
                {
                    "status": "failed",
                    "reason": "malformed_state",
                    "error": "malformed state.json: %s" % state_data,
                    "request_id": request_id,
                    "persisted_state_status": "malformed",
                },
                supervisor,
            )
        if state_status in ("unrecognized_nonempty", "invalid_dir", "inaccessible"):
            return (
                {
                    "status": "failed",
                    "reason": "unrecognized_stack_dir",
                    "error": "%s: %s" % (state_status, state_data),
                    "request_id": request_id,
                    "persisted_state_status": None,
                },
                supervisor,
            )
        if state_status == "present" and state_data.get("status") == "building":
            return (
                {
                    "status": "failed",
                    "reason": "abandoned_building_requires_operator_recovery",
                    "error": (
                        "stack is in abandoned 'building' state (old request_id=%s, supervisor_pid=%s, "
                        "boot_id=%s); verify no lingering workers are active before manual cleanup"
                        % (
                            state_data.get("request_id"),
                            state_data.get("supervisor_pid"),
                            state_data.get("boot_id"),
                        )
                    ),
                    "abandoned_state": state_data,
                    "request_id": request_id,
                    "persisted_state_status": "building",
                },
                supervisor,
            )

        # 5. Authoritative locked `reused` decision.
        if state_status == "present" and _is_ready_match(
            work_root, stack_id, state_data, recipe_sha256, stable_facts, target_devices
        ):
            return (
                {
                    "status": "reused",
                    "reason": "already_ready",
                    "request_id": request_id,
                    "observed_ready_request_id": state_data.get("request_id"),
                    "persisted_state_status": "ready",
                    "state": state_data,
                    "preflight": preflight,
                },
                supervisor,
            )

        # 6. Same-recipe host-facts or devices-expansion drift -> verify managed layout + deadline + pinned volume,
        # publish durable blocking `building`, re-smoke, clean workspace, then publish `ready` relative to pinned fd.
        if (
            state_status == "present"
            and state_data.get("status") == "ready"
            and state_data.get("recipe_sha256") == recipe_sha256
            and _verify_managed_stack_layout(work_root, stack_id, state_data.get("python_runtime_dir"))
        ):
            _check_not_expired_or_interrupted(supervisor, deadline, "drift re-verification")
            _verify_pinned_work_root()
            stack_dir_fd = _open_pinned_stack_dir_fd(wr_fd, stack_id, create=False)
            tmp_fd = _ensure_rel_dir_under_fd(wr_fd, ("tmp",), mode=0o700)
            try:
                os.mkdir(request_id, 0o700, dir_fd=tmp_fd)
                created_req_tmp = True
            finally:
                os.close(tmp_fd)

            py_dir = state_data["python_runtime_dir"]
            uv_bin = state_data["uv_bin"]
            try:
                _publish_building_transition(
                    state_path,
                    stack_id=stack_id,
                    stack_version=stack_version,
                    recipe_sha256=recipe_sha256,
                    lock_sha256=lock_sha256,
                    request_id=request_id,
                    proc_root=proc_root,
                    supervisor=supervisor,
                    deadline=deadline,
                    stage="drift building state publication",
                    parent_fd=stack_dir_fd,
                    verify_volume=_verify_pinned_work_root,
                )
            except TimeoutError:
                raise
            except OSError as write_err:
                state_write_error_pre = str(write_err)
                raise
            last_committed_state_status = "building"
            mutated = True

            _verify_pinned_work_root()
            smoke_res = _run_smoke(
                work_root,
                stack_id,
                py_dir,
                req_tmp_dir,
                target_devices,
                preflight,
                visibility_vars,
                supervisor,
                deadline,
            )
            _verify_pinned_work_root()
            _remove_req_tmp_strict(req_tmp_dir)
            created_req_tmp = False
            new_state = {
                "schema_version": STATE_SCHEMA_VERSION,
                "status": "ready",
                "stack_id": stack_id,
                "stack_version": stack_version,
                "recipe_sha256": recipe_sha256,
                "lock_sha256": lock_sha256,
                "python_runtime_dir": py_dir,
                "uv_bin": uv_bin,
                "verified_host_facts": stable_facts,
                "verified_devices": sorted(target_devices),
                "request_id": request_id,
                "updated_at": _utc_now(),
                "smoke_summary": smoke_res,
            }
            try:
                _atomic_write_json(
                    state_path,
                    new_state,
                    mode=0o644,
                    pre_replace_check=_pre_replace_guard("drift ready state publication"),
                    parent_fd=stack_dir_fd,
                )
            except (TimeoutError, ValueError):
                raise
            except OSError as write_err:
                state_write_error_pre = str(write_err)
                raise
            last_committed_state_status = "ready"
            return (
                {
                    "status": "ok",
                    "reason": "reverified_after_drift",
                    "request_id": request_id,
                    "persisted_state_status": "ready",
                    "state": new_state,
                    "preflight": preflight,
                },
                supervisor,
            )

        # 7. Full rebuild: verify ALL required artifacts (under deadline) & take FRESH free-disk sample
        # BEFORE publishing `building` or touching venv!
        required_artifacts = [
            {"sha256": uv_meta["sha256"], "size": uv_meta["size"]},
            {"sha256": py_meta["sha256"], "size": py_meta["size"]},
        ] + [{"sha256": w["sha256"], "size": w["size"]} for w in wheels]
        _present, missing_digests = _inspect_cached_blobs(work_root, required_artifacts, deadline=deadline)
        disk = _verify_pinned_work_root()
        if missing_digests:
            return (
                {
                    "status": "needs_upload",
                    "reason": "missing_cached_artifacts",
                    "missing_digests": missing_digests,
                    "disk": disk,
                    "min_free_bytes": required_margin_bytes,
                    "request_id": request_id,
                    "persisted_state_status": last_committed_state_status,
                },
                supervisor,
            )

        if disk["free_bytes"] < required_margin_bytes:
            return (
                {
                    "status": "failed",
                    "reason": "insufficient_disk_space",
                    "error": "free space %d bytes < required %d bytes before mutation"
                    % (disk["free_bytes"], required_margin_bytes),
                    "disk": disk,
                    "request_id": request_id,
                    "persisted_state_status": last_committed_state_status,
                },
                supervisor,
            )

        # 8. Recheck deadline & cancellation & pinned volume before staging and right before atomic `building` replace!
        _check_not_expired_or_interrupted(supervisor, deadline, "stack rebuild mutation")
        _verify_pinned_work_root()
        for rel_parts in (("cache", "uv"), ("cache", "xdg"), ("home",), ("tmp",)):
            sub_fd = _ensure_rel_dir_under_fd(wr_fd, rel_parts, mode=0o700)
            os.close(sub_fd)
        stack_dir_fd = _open_pinned_stack_dir_fd(wr_fd, stack_id, create=True)
        tmp_fd = _ensure_rel_dir_under_fd(wr_fd, ("tmp",), mode=0o700)
        try:
            os.mkdir(request_id, 0o700, dir_fd=tmp_fd)
            created_req_tmp = True
        finally:
            os.close(tmp_fd)

        try:
            _publish_building_transition(
                state_path,
                stack_id=stack_id,
                stack_version=stack_version,
                recipe_sha256=recipe_sha256,
                lock_sha256=lock_sha256,
                request_id=request_id,
                proc_root=proc_root,
                supervisor=supervisor,
                deadline=deadline,
                stage="rebuild building state publication",
                parent_fd=stack_dir_fd,
                verify_volume=_verify_pinned_work_root,
            )
        except TimeoutError:
            raise
        except OSError as write_err:
            state_write_error_pre = str(write_err)
            raise
        last_committed_state_status = "building"
        mutated = True

        # 9-11. Stage-verify-publish runtimes, project snapshot, venv creation & offline sync + overlays.
        _verify_pinned_work_root()
        uv_bin = _ensure_uv_runtime(work_root, uv_meta, wr_fd=wr_fd, verify_volume=_verify_pinned_work_root)
        _verify_pinned_work_root()
        py_runtime_dir, standalone_python = _ensure_python_runtime(
            work_root, py_meta, supervisor, deadline, wr_fd=wr_fd, verify_volume=_verify_pinned_work_root
        )
        _verify_pinned_work_root()
        _build_and_sync_venv(
            work_root,
            stack_dir,
            req_tmp_dir,
            uv_bin,
            standalone_python,
            wheels,
            post_sync_overlays,
            payload,
            supervisor,
            deadline,
            stack_dir_fd=stack_dir_fd,
            verify_volume=_verify_pinned_work_root,
        )
        _verify_pinned_work_root()

        # 12. Write activate-c2kernel.sh and materialized smoke.py into pinned stack_dir_fd, run real hardware smoke.
        activate_content = _render_activate_script(work_root, stack_id, payload["activate_prelude_text"])
        _atomic_write_bytes_anchored(
            stack_dir,
            "activate-c2kernel.sh",
            activate_content.encode("utf-8"),
            mode=0o644,
            pre_replace_check=_verify_pinned_work_root,
            parent_fd=stack_dir_fd,
        )
        _atomic_write_bytes_anchored(
            stack_dir,
            "smoke.py",
            payload["smoke_script_text"].encode("utf-8"),
            mode=0o644,
            pre_replace_check=_verify_pinned_work_root,
            parent_fd=stack_dir_fd,
        )

        smoke_res = _run_smoke(
            work_root,
            stack_id,
            py_runtime_dir,
            req_tmp_dir,
            target_devices,
            preflight,
            visibility_vars,
            supervisor,
            deadline,
        )
        _verify_pinned_work_root()

        # 13. Clean request scratch BEFORE publishing `ready` (frees disk & confirms tidy workspace).
        _remove_req_tmp_strict(req_tmp_dir)
        created_req_tmp = False
        ready_state = {
            "schema_version": STATE_SCHEMA_VERSION,
            "status": "ready",
            "stack_id": stack_id,
            "stack_version": stack_version,
            "recipe_sha256": recipe_sha256,
            "lock_sha256": lock_sha256,
            "python_runtime_dir": py_runtime_dir,
            "uv_bin": uv_bin,
            "verified_host_facts": stable_facts,
            "verified_devices": sorted(target_devices),
            "request_id": request_id,
            "updated_at": _utc_now(),
            "smoke_summary": smoke_res,
        }
        try:
            _atomic_write_json(
                state_path,
                ready_state,
                mode=0o644,
                pre_replace_check=_pre_replace_guard("rebuild ready state publication"),
                parent_fd=stack_dir_fd,
            )
        except (TimeoutError, ValueError):
            raise
        except OSError as write_err:
            state_write_error_pre = str(write_err)
            raise
        last_committed_state_status = "ready"
        return (
            {
                "status": "ok",
                "reason": "installed",
                "request_id": request_id,
                "persisted_state_status": "ready",
                "state": ready_state,
                "preflight": preflight,
            },
            supervisor,
        )
    except Exception as error:
        if supervisor.drain_unconfirmed:
            reason = "drain_unconfirmed"
        elif isinstance(error, TimeoutError):
            reason = "timeout"
        elif isinstance(error, OSError) and error.errno == errno.ENOSPC:
            reason = "enospc"
        else:
            reason = "apply_failed"
        persisted = last_committed_state_status
        state_write_error = state_write_error_pre
        cleanup_error = None

        # Order: after confirmed empty session, remove request scratch FIRST (only if work_root path
        # still points to the pinned volume!), then publish retryable `failed` into pinned stack_dir_fd.
        # If workspace cleanup fails, retain blocking `building` state so automatic retry cannot run over stale scratch.
        if not supervisor.drain_unconfirmed and created_req_tmp:
            try:
                st_cur = os.lstat(work_root)
                if st_cur.st_dev != pinned_dev or st_cur.st_ino != pinned_ino:
                    cleanup_error = "work_root pathname diverged from pinned volume; refusing path-based scratch cleanup"
                else:
                    _remove_req_tmp_strict(req_tmp_dir)
                    created_req_tmp = False
            except OSError as clean_err:
                cleanup_error = str(clean_err)

        if mutated and not supervisor.drain_unconfirmed and cleanup_error is None:
            failed_state = {
                "schema_version": STATE_SCHEMA_VERSION,
                "status": "failed",
                "stack_id": stack_id,
                "stack_version": stack_version,
                "recipe_sha256": recipe_sha256,
                "lock_sha256": lock_sha256,
                "request_id": request_id,
                "error": str(error)[:2000],
                "updated_at": _utc_now(),
            }
            try:
                _atomic_write_json(state_path, failed_state, mode=0o644, parent_fd=stack_dir_fd)
                last_committed_state_status = "failed"
                persisted = "failed"
            except OSError as write_err:
                state_write_error = str(write_err)
                persisted = last_committed_state_status
        reply = {
            "status": "failed",
            "reason": reason,
            "error": str(error)[:2000],
            "request_id": request_id,
            "persisted_state_status": persisted,
            "state_write_error": state_write_error,
            "cleanup_error": cleanup_error,
            "drain_unconfirmed": supervisor.drain_unconfirmed,
        }
        if supervisor.retained_stage_dirs:
            reply["retained_stage_dirs"] = list(supervisor.retained_stage_dirs)
        return (reply, supervisor)
    finally:
        if created_req_tmp and not supervisor.drain_unconfirmed and not mutated:
            try:
                st_cur = os.lstat(work_root)
                if st_cur.st_dev == pinned_dev and st_cur.st_ino == pinned_ino:
                    _remove_req_tmp_strict(req_tmp_dir)
            except OSError:
                pass
        if stack_dir_fd is not None:
            try:
                os.close(stack_dir_fd)
            except OSError:
                pass
        try:
            os.close(wr_fd)
        except OSError:
            pass
        if not hold_unconfirmed or not supervisor.drain_unconfirmed:
            supervisor.release_all_locks()
            supervisor.restore_signal_handlers()


def _cmd_apply(payload, *, proc_root="/proc"):
    result, _supervisor = _cmd_apply_core(payload, proc_root=proc_root, hold_unconfirmed=False)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(prog="remote_setup")
    parser.add_argument("--mode", required=True, choices=("inspect", "adopt", "receive-blob", "apply"))
    parser.add_argument("--work-root", default=None)
    parser.add_argument("--digest", default=None)
    parser.add_argument("--size", type=int, default=None)
    parser.add_argument("--expected-mountpoint", default=None)
    parser.add_argument("--expected-fstype", default=None)
    parser.add_argument("--expected-mount-dev", type=int, default=None)
    parser.add_argument("--expected-mount-ino", type=int, default=None)
    parser.add_argument("--expected-anchor-path", default=None)
    parser.add_argument("--expected-anchor-dev", type=int, default=None)
    parser.add_argument("--expected-anchor-ino", type=int, default=None)
    parser.add_argument("--proc-root", default="/proc")
    args = parser.parse_args(argv)

    if args.mode == "receive-blob":
        if not args.work_root or not args.digest or args.size is None:
            _safe_write(sys.stdout, json.dumps({"ok": False, "reason": "bad_args", "error": "missing receive-blob args"}) + "\n")
            return 2
        result = _cmd_receive_blob(
            args.work_root,
            args.digest,
            args.size,
            expected_mountpoint=args.expected_mountpoint,
            expected_fstype=args.expected_fstype,
            expected_mount_dev=args.expected_mount_dev,
            expected_mount_ino=args.expected_mount_ino,
            expected_anchor_path=args.expected_anchor_path,
            expected_anchor_dev=args.expected_anchor_dev,
            expected_anchor_ino=args.expected_anchor_ino,
        )
        _safe_write(sys.stdout, json.dumps(result, ensure_ascii=False) + "\n")
        return 0 if result.get("ok") else 1

    try:
        payload = json.loads(sys.stdin.read())
    except json.JSONDecodeError as error:
        _safe_write(
            sys.stdout,
            json.dumps({"status": "failed", "ok": False, "reason": "bad_payload", "error": str(error)}) + "\n",
        )
        return 2

    if args.mode == "inspect":
        result = _cmd_inspect(payload)
        _safe_write(sys.stdout, json.dumps(result, ensure_ascii=False) + "\n")
        return 0
    if args.mode == "adopt":
        try:
            result = _cmd_adopt(payload)
            _safe_write(sys.stdout, json.dumps(result, ensure_ascii=False) + "\n")
            return 0
        except Exception as error:
            _safe_write(sys.stdout, json.dumps({"ok": False, "reason": "adopt_failed", "error": str(error)}) + "\n")
            return 1
    if args.mode == "apply":
        result, supervisor = _cmd_apply_core(payload, proc_root=args.proc_root, hold_unconfirmed=True)
        try:
            _safe_write(sys.stdout, json.dumps(result, ensure_ascii=False) + "\n")
            if supervisor is not None and supervisor.drain_unconfirmed:
                supervisor.hold_locks_until_confirmed(poll_sec=float(payload.get("unconfirmed_poll_sec", 0.25)))
        finally:
            if supervisor is not None:
                supervisor.release_all_locks()
                supervisor.restore_signal_handlers()
        return 0 if result.get("status") in ("ok", "reused", "needs_upload") else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
