"""Lab-side host setup orchestrator: offline cache, `ssh -T` streaming delivery, and `0600` reporting."""

import base64
from dataclasses import asdict
import hashlib
import http.client
import io
import json
import os
import pathlib
import posixpath
import re
import secrets
import shlex
import signal
import socket
import stat
import subprocess
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.request
import zlib

from c2kernel import hosts, probe, profiles, transport

DEFAULT_SETUP_TIMEOUT = 900
MIN_INSTALL_MARGIN_FLOOR_BYTES = 512 * 1024 * 1024  # 512 MiB floor for tiny stacks
REMOTE_SETUP_FILE = pathlib.Path(__file__).resolve().parent / "remote_setup.py"
ARTIFACT_MIRROR_ENV = "C2KERNEL_ARTIFACT_MIRRORS"

_ALLOWED_PHASE_B_STATUSES = frozenset({"ok", "reused", "busy", "failed", "needs_upload"})
_ALLOWED_PERSISTED_STATES = frozenset({None, "ready", "failed", "building", "malformed"})
_ALLOWED_OK_REASONS = frozenset({"installed", "reverified_after_drift"})
_ALLOWED_BUSY_REASONS = frozenset({"lock_busy", "device_occupied"})
_ALLOWED_FAILURE_REASONS = frozenset(
    {
        "occupancy_unknown",
        "preflight_failed",
        "invalid_work_root",
        "malformed_state",
        "unrecognized_stack_dir",
        "abandoned_building_requires_operator_recovery",
        "insufficient_disk_space",
        "enospc",
        "timeout",
        "drain_unconfirmed",
        "apply_failed",
        "remote_error",
    }
)
_ALLOWED_UPLOAD_REASONS = frozenset(
    {
        "enospc",
        "io_error",
        "validation_error",
        "invalid_digest",
        "invalid_size",
        "invalid_work_root",
        "invalid_cache_dir",
        "size_mismatch",
        "digest_mismatch",
        "cache_conflict",
        "upload_failed",
        "upload_timeout",
        "upload_ack_mismatch",
    }
)

_ALLOWED_REPORT_STATUSES = frozenset(
    {"ok", "reused", "busy", "failed", "unknown", "not_ready", "report_write_failed"}
)
_ALLOWED_WORK_ROOT_STATUSES = frozenset(
    {
        "valid",
        "missing_root",
        "empty_root",
        "symlink",
        "not_dir",
        "world_writable",
        "unrecognized_nonempty",
        "invalid_marker",
        "invalid_path",
        "inaccessible",
    }
)
_ALLOWED_STATE_STATUSES = frozenset(
    {"missing", "present", "malformed", "unrecognized_nonempty", "invalid_dir", "inaccessible"}
)
_ALLOWED_STACK_STATES = frozenset({"ready", "building", "failed"})
_ALLOWED_OCCUPANCY_VALUES = frozenset({"idle", "occupied", "unknown"})
_ALLOWED_OCCUPANCY_SCOPES = frozenset({"target_devices", "all_devices", "host", "unknown"})
_ALLOWED_SUPPORT_TIERS = frozenset({"verified_target", "unverified"})
_ALLOWED_PUBLISHED_VALUES = frozenset({"created", "reused"})
_ALL_ALLOWED_REASONS = (
    _ALLOWED_OK_REASONS
    | _ALLOWED_BUSY_REASONS
    | _ALLOWED_FAILURE_REASONS
    | _ALLOWED_UPLOAD_REASONS
    | frozenset(
        {
            "already_ready",
            "missing_cached_artifacts",
            "inspect_timeout",
            "inspect_failed",
            "adopt_failed",
            "artifact_prepare_failed",
            "concurrent_cache_miss",
            "local_report_write_failed",
            "phase_b_reply_lost",
            "phase_b_invalid_reply",
            "unexpected_loop_exit",
        }
    )
)


# Only documented closed enum values (validated against their allowed set) and locally verified
# identities are exempted from secret scrubbing. Every unvalidated remote string — even at a
# recognized key path — is treated as diagnostic text and scrubbed via `probe.redact_text`.
def _make_structured_enum_paths() -> dict[tuple[str, ...], frozenset[str]]:
    enum_paths: dict[tuple[str, ...], frozenset[str]] = {
        ("status",): _ALLOWED_REPORT_STATUSES,
        ("remote_status",): _ALLOWED_REPORT_STATUSES,
        ("reason",): _ALL_ALLOWED_REASONS,
        ("persisted_state_status",): frozenset({"ready", "failed", "building", "malformed", "unknown"}),
        ("work_root_status",): _ALLOWED_WORK_ROOT_STATUSES,
        ("state_status",): _ALLOWED_STATE_STATUSES,
        ("uploaded", "*", "published"): _ALLOWED_PUBLISHED_VALUES,
        ("inspect", "work_root_status"): _ALLOWED_WORK_ROOT_STATUSES,
        ("inspect", "state_status"): _ALLOWED_STATE_STATUSES,
    }
    for prefix in (("state",), ("abandoned_state",), ("inspect", "state")):
        enum_paths[prefix + ("status",)] = _ALLOWED_STACK_STATES
    for prefix in (("preflight",), ("inspect", "preflight")):
        enum_paths[prefix + ("occupancy",)] = _ALLOWED_OCCUPANCY_VALUES
        enum_paths[prefix + ("occupancy_scope",)] = _ALLOWED_OCCUPANCY_SCOPES
        enum_paths[prefix + ("support_tier",)] = _ALLOWED_SUPPORT_TIERS
    return enum_paths


_STRUCTURED_ENUM_PATHS = _make_structured_enum_paths()

_ALLOWED_PHASE_B_KEYS = frozenset(
    {
        "status",
        "reason",
        "error",
        "observed_ready_request_id",
        "persisted_state_status",
        "state_write_error",
        "cleanup_error",
        "drain_unconfirmed",
        "retained_stage_dirs",
        "state",
        "abandoned_state",
        "preflight",
        "disk",
        "missing_digests",
        "min_free_bytes",
    }
)


def compute_install_margin_bytes(identity: profiles.ProfileIdentity) -> int:
    """Derive a conservative remote install disk allowance from pinned artifact sizes."""
    wheel_sum = sum(w.size for w in identity.install_plan.wheels)
    py_size = identity.python_artifact.size
    uv_size = identity.uv_artifact.size
    derived = 5 * wheel_sum + 5 * py_size + 3 * uv_size + MIN_INSTALL_MARGIN_FLOOR_BYTES
    return max(MIN_INSTALL_MARGIN_FLOOR_BYTES, derived)


def generate_request_id() -> str:
    return f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(4)}"


def build_remote_setup_command(mode: str, *extra_args: str) -> str:
    """Build a POSIX `sh` launcher that prefers `/usr/bin/python3` (>= 3.8) and separates script from stdin."""
    src = REMOTE_SETUP_FILE.read_bytes()
    b64 = base64.b64encode(zlib.compress(src, 9)).decode("ascii")
    boot_py = (
        f"import base64,zlib;"
        f"exec(compile(zlib.decompress(base64.b64decode({b64!r})),'remote_setup.py','exec'),"
        f"{{'__name__':'__main__'}})"
    )
    quoted_args = " ".join(shlex.quote(arg) for arg in ("--mode", mode, *extra_args))
    ver_check = "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)"
    return (
        "set -eu\n"
        'PY=""\n'
        f"if [ -x /usr/bin/python3 ] && /usr/bin/python3 -B -I -c {shlex.quote(ver_check)} 2>/dev/null; then\n"
        "  PY=/usr/bin/python3\n"
        f"elif command -v python3 >/dev/null 2>&1 && python3 -B -I -c {shlex.quote(ver_check)} 2>/dev/null; then\n"
        "  PY=$(command -v python3)\n"
        "else\n"
        '  echo "c2kernel: remote host requires system python3 >= 3.8" >&2\n'
        "  exit 127\n"
        "fi\n"
        f'exec "$PY" -B -I -c {shlex.quote(boot_py)} {quoted_args}\n'
    )


def _ensure_private_dir(path: pathlib.Path, *, mode: int = 0o700) -> pathlib.Path:
    """Ensure directory exists with no symlink components at or below `path`, owned by current UID, mode `0700`."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        path.mkdir(parents=True, mode=mode, exist_ok=True)
        path.chmod(mode)
        st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Protected directory must not be a symlink: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Expected a directory path, got non-directory: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise ValueError(f"Directory must be owned by the current user: {path}")
    actual_mode = stat.S_IMODE(st.st_mode)
    if actual_mode & 0o077:
        raise ValueError(f"Directory permissions {actual_mode:03o} are too broad; must be owner-only (0700): {path}")
    return path


def _ensure_lab_subdir_chain(lab_dir: pathlib.Path, *parts: str) -> pathlib.Path:
    cur = _ensure_private_dir(lab_dir, mode=0o700)
    for part in parts:
        cur = _ensure_private_dir(cur / part, mode=0o700)
    return cur


def _verify_regular_file_sha_and_size(path: pathlib.Path, *, deadline: float | None = None) -> tuple[str, int]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Cache entry must be a regular file: {path}")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as handle:
            fd = None
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError(f"setup timeout expired while verifying {path.name}")
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                total += len(chunk)
        return digest.hexdigest(), total
    finally:
        if fd is not None:
            os.close(fd)


def _parse_artifact_mirrors() -> dict[str, str]:
    """Parse and validate optional `C2KERNEL_ARTIFACT_MIRRORS` JSON mapping."""
    mirror_json = os.environ.get(ARTIFACT_MIRROR_ENV, "").strip()
    if not mirror_json:
        return {}
    try:
        mapping = json.loads(mirror_json)
    except json.JSONDecodeError as error:
        raise ValueError(f"{ARTIFACT_MIRROR_ENV} is not valid JSON: {error}") from None
    if not isinstance(mapping, dict) or not all(
        isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()
        for k, v in mapping.items()
    ):
        raise ValueError(
            f"{ARTIFACT_MIRROR_ENV} must be a JSON object mapping non-empty keys to non-empty URLs"
        )
    return {k: v.strip() for k, v in mapping.items()}


def _resolve_artifact_download_url(item: dict[str, Any]) -> str:
    """Allow optional lab-side mirror override while ALWAYS verifying the pinned SHA-256."""
    mapping = _parse_artifact_mirrors()
    for key in (item["sha256"], item["filename"], item["url"]):
        override = mapping.get(key)
        if override is not None:
            return override
    return item["url"]


_GENERATED_REQUEST_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$", re.ASCII)
_ISO_UTC_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", re.ASCII)
_RETAINED_STAGE_SPECS = (
    ("python", re.compile(r"^\.stage-python-[1-9][0-9]*-[0-9a-f]{12}$", re.ASCII)),
)


def _is_valid_retained_stage_path(path_str: str, work_root: str) -> bool:
    """Validate a generated remote staging directory path strictly under the configured work_root."""
    norm_wr = posixpath.normpath(work_root)
    for sub, name_re in _RETAINED_STAGE_SPECS:
        prefix = f"{norm_wr}/{sub}/"
        if path_str.startswith(prefix):
            return bool(name_re.fullmatch(path_str[len(prefix) :]))
    return False

_REQUEST_ID_PATHS = frozenset(
    {
        ("state_request_id",),
        ("observed_ready_request_id",),
        ("state", "request_id"),
        ("abandoned_state", "request_id"),
        ("inspect", "state_request_id"),
        ("inspect", "state", "request_id"),
    }
)
_TIMESTAMP_PATHS = frozenset(
    {
        ("state", "updated_at"),
        ("abandoned_state", "updated_at"),
        ("inspect", "state", "updated_at"),
    }
)

_SCHEMA_KEYS_BY_PARENT: dict[tuple[str, ...], frozenset[str]] = {
    (): frozenset(
        {
            "schema_version",
            "status",
            "remote_status",
            "reason",
            "error",
            "host",
            "profile",
            "profile_overridden",
            "stack_id",
            "stack_version",
            "work_root",
            "work_root_status",
            "work_root_detail",
            "recipe_sha256",
            "lock_sha256",
            "request_id",
            "observed_ready_request_id",
            "state_request_id",
            "persisted_state_status",
            "state_status",
            "preflight_ok",
            "verified_ready_matches",
            "same_recipe_drift_candidate",
            "check_only",
            "started_at",
            "finished_at",
            "report_path",
            "target_report_path",
            "report_write_error",
            "state_write_error",
            "cleanup_error",
            "drain_unconfirmed",
            "retained_stage_dirs",
            "uploaded",
            "missing_digests",
            "present_digests",
            "min_free_bytes",
            "disk",
            "state",
            "abandoned_state",
            "preflight",
            "inspect",
        }
    ),
    ("uploaded", "*"): frozenset({"filename", "digest", "size", "published"}),
    ("inspect",): frozenset(
        {
            "ok",
            "work_root",
            "work_root_status",
            "work_root_detail",
            "disk",
            "preflight",
            "preflight_ok",
            "resolved_devices",
            "state_status",
            "state",
            "state_request_id",
            "verified_ready_matches",
            "same_recipe_drift_candidate",
            "present_digests",
            "missing_digests",
        }
    ),
    ("disk",): frozenset(
        {
            "checked_ancestor",
            "mountpoint",
            "fstype",
            "mount_dev",
            "mount_ino",
            "anchor_path",
            "anchor_dev",
            "anchor_ino",
            "free_bytes",
            "total_bytes",
        }
    ),
    ("inspect", "disk"): frozenset(
        {
            "checked_ancestor",
            "mountpoint",
            "fstype",
            "mount_dev",
            "mount_ino",
            "anchor_path",
            "anchor_dev",
            "anchor_ino",
            "free_bytes",
            "total_bytes",
        }
    ),
    ("preflight",): frozenset(
        {
            "preflight_ok",
            "error",
            "support_tier",
            "resolved_devices",
            "physical_to_logical",
            "device_topology",
            "occupancy",
            "occupancy_detail",
            "occupancy_scope",
            "stable_host_facts",
            "tools",
        }
    ),
    ("inspect", "preflight"): frozenset(
        {
            "preflight_ok",
            "error",
            "support_tier",
            "resolved_devices",
            "physical_to_logical",
            "device_topology",
            "occupancy",
            "occupancy_detail",
            "occupancy_scope",
            "stable_host_facts",
            "tools",
        }
    ),
    ("preflight", "device_topology", "*"): frozenset({"logical_id", "bus_id", "name", "pci_namespace_shared"}),
    ("inspect", "preflight", "device_topology", "*"): frozenset(
        {"logical_id", "bus_id", "name", "pci_namespace_shared"}
    ),
}

_STATE_SCHEMA_KEYS = frozenset(
    {
        "schema_version",
        "status",
        "stack_id",
        "stack_version",
        "recipe_sha256",
        "lock_sha256",
        "request_id",
        "updated_at",
        "error",
        "boot_id",
        "supervisor_pid",
        "supervisor_start_time",
        "python_runtime_dir",
        "uv_bin",
        "verified_host_facts",
        "verified_devices",
        "smoke_summary",
    }
)
_SMOKE_SUMMARY_KEYS = frozenset({"ok", "verified_devices", "full_suite_device", "isolation", "devices"})
_SMOKE_DEVICE_KEYS = frozenset({"physical_device", "expected_bus_id", "pci_namespace_shared", "full_suite", "isolation"})
_CORE_HOST_FACT_KEYS = frozenset({"arch", "card_models", "driver_version", "physical_devices"})
_CORE_ISOLATION_KEYS = frozenset(
    {
        "sys_executable",
        "sys_base_prefix",
        "module_origins",
        "cmake_version",
        "cmake_path",
        "ninja_path",
        "sqlite_version",
    }
)
_SCHEMA_KEYS_BY_PARENT[("preflight", "stable_host_facts")] = _CORE_HOST_FACT_KEYS
_SCHEMA_KEYS_BY_PARENT[("inspect", "preflight", "stable_host_facts")] = _CORE_HOST_FACT_KEYS
for _st_prefix in (("state",), ("abandoned_state",), ("inspect", "state")):
    _SCHEMA_KEYS_BY_PARENT[_st_prefix] = _STATE_SCHEMA_KEYS
    _SCHEMA_KEYS_BY_PARENT[_st_prefix + ("verified_host_facts",)] = _CORE_HOST_FACT_KEYS
    _SCHEMA_KEYS_BY_PARENT[_st_prefix + ("smoke_summary",)] = _SMOKE_SUMMARY_KEYS
    _SCHEMA_KEYS_BY_PARENT[_st_prefix + ("smoke_summary", "isolation")] = _CORE_ISOLATION_KEYS
    _SCHEMA_KEYS_BY_PARENT[_st_prefix + ("smoke_summary", "devices", "*")] = _SMOKE_DEVICE_KEYS
    _SCHEMA_KEYS_BY_PARENT[_st_prefix + ("smoke_summary", "devices", "*", "isolation")] = _CORE_ISOLATION_KEYS


def _expand_profile_schema_keys(
    declared: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...],
) -> dict[tuple[str, ...], frozenset[str]]:
    """Expand profile-declared evidence field names onto their scoped report parent paths."""
    merged: dict[tuple[str, ...], set[str]] = {k: set(v) for k, v in _SCHEMA_KEYS_BY_PARENT.items()}
    for rel_path, keys in declared:
        if not rel_path or not keys:
            continue
        root = rel_path[0]
        tail = rel_path[1:]
        targets: list[tuple[str, ...]] = []
        if root == "host_facts":
            targets.extend(
                [
                    ("preflight", "stable_host_facts") + tail,
                    ("inspect", "preflight", "stable_host_facts") + tail,
                    ("state", "verified_host_facts") + tail,
                    ("abandoned_state", "verified_host_facts") + tail,
                    ("inspect", "state", "verified_host_facts") + tail,
                ]
            )
        elif root == "tools":
            targets.extend([("preflight", "tools") + tail, ("inspect", "preflight", "tools") + tail])
        elif root == "smoke_isolation":
            for st_prefix in (("state",), ("abandoned_state",), ("inspect", "state")):
                targets.append(st_prefix + ("smoke_summary", "isolation") + tail)
                targets.append(st_prefix + ("smoke_summary", "devices", "*", "isolation") + tail)
        elif root == "smoke_device":
            for st_prefix in (("state",), ("abandoned_state",), ("inspect", "state")):
                targets.append(st_prefix + ("smoke_summary", "devices", "*") + tail)
        for tpath in targets:
            merged.setdefault(tpath, set()).update(keys)
    return {k: frozenset(v) for k, v in merged.items()}

_DEVICE_MAP_PARENTS = frozenset(
    {
        ("preflight", "device_topology"),
        ("preflight", "physical_to_logical"),
        ("inspect", "preflight", "device_topology"),
        ("inspect", "preflight", "physical_to_logical"),
        ("state", "smoke_summary", "devices"),
        ("abandoned_state", "smoke_summary", "devices"),
        ("inspect", "state", "smoke_summary", "devices"),
    }
)


def _resolve_addrinfo_with_deadline(host: str, port: int, deadline: float) -> list[Any]:
    """Run blocking `socket.getaddrinfo` bounded by the absolute monotonic `deadline`."""
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise TimeoutError("setup timeout expired before DNS resolution")
    done = threading.Event()
    result_box: list[Any] = []
    err_box: list[BaseException] = []

    def _worker() -> None:
        try:
            result_box.append(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
        except BaseException as exc:
            err_box.append(exc)
        finally:
            done.set()

    th = threading.Thread(target=_worker, daemon=True)
    th.start()
    if not done.wait(timeout=max(rem, 0.001)):
        raise TimeoutError("setup timeout expired during DNS resolution")
    if err_box:
        raise err_box[0]
    return result_box[0]


def _create_deadline_connection(
    address: tuple[str, int],
    deadline: float,
    source_address: tuple[str, int] | None = None,
) -> socket.socket:
    """Resolve DNS and connect a TCP socket under a single absolute monotonic deadline with address fallback."""
    host, port = address
    infos = _resolve_addrinfo_with_deadline(host, port, deadline)
    if not infos:
        raise OSError(f"getaddrinfo returned an empty list for {address!r}")

    last_err: OSError | None = None
    total = len(infos)
    for idx, (af, socktype, proto, _canonname, sa) in enumerate(infos):
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise TimeoutError("setup timeout expired while connecting")
        remaining_addrs = total - idx
        if remaining_addrs > 1:
            per_addr_timeout = min(15.0, max(rem / remaining_addrs, min(rem, 0.05)))
        else:
            per_addr_timeout = min(60.0, max(rem, 0.005))
        sock: socket.socket | None = None
        try:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(per_addr_timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except (TimeoutError, socket.timeout) as err:
            last_err = err
            if sock is not None:
                sock.close()
            if deadline - time.monotonic() <= 0.0:
                raise TimeoutError("setup timeout expired while connecting") from None
            continue
        except OSError as err:
            last_err = err
            if sock is not None:
                sock.close()
    if isinstance(last_err, (TimeoutError, socket.timeout)):
        raise TimeoutError("setup timeout expired while connecting") from None
    if last_err is not None:
        raise last_err
    raise OSError(f"unable to connect to {address!r}")


class _DeadlineRawIO(io.RawIOBase):
    """Socket reader enforcing an absolute monotonic deadline on every `recv_into` (headers and body)."""

    def __init__(self, owner: "_DeadlineSocket", deadline: float) -> None:
        self._owner = owner
        self._sock = owner._sock
        self._deadline = deadline
        self._released = False

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        while True:
            rem = self._deadline - time.monotonic()
            if rem <= 0.0:
                raise TimeoutError("setup timeout expired during artifact download")
            self._sock.settimeout(min(60.0, max(rem, 0.005)))
            try:
                return self._sock.recv_into(b)
            except InterruptedError:
                continue
            except (TimeoutError, socket.timeout):
                raise TimeoutError("setup timeout expired during artifact download") from None

    def close(self) -> None:
        if not self._released:
            self._released = True
            self._owner._release_ref()
        super().close()


class _DeadlineSocket:
    """Ref-counted socket wrapper enforcing an absolute monotonic deadline on send, headers, and body reads."""

    def __init__(self, sock: Any, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline
        self._refs = 1
        self._sock_closed = False

    def _release_ref(self) -> None:
        self._refs -= 1
        if self._refs <= 0 and not self._sock_closed:
            self._sock_closed = True
            self._sock.close()

    def _remaining_timeout(self) -> float:
        rem = self._deadline - time.monotonic()
        if rem <= 0.0:
            raise TimeoutError("setup timeout expired during artifact download")
        return min(60.0, max(rem, 0.005))

    def sendall(self, data: Any, flags: int = 0) -> None:
        view = memoryview(data).cast("B")
        offset = 0
        total = len(view)
        while offset < total:
            self._sock.settimeout(self._remaining_timeout())
            try:
                sent = self._sock.send(view[offset : offset + 65536], flags)
            except InterruptedError:
                continue
            except (TimeoutError, socket.timeout):
                raise TimeoutError("setup timeout expired during artifact download") from None
            if sent == 0:
                raise OSError("socket connection broken during send")
            offset += sent

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        self._sock.settimeout(self._remaining_timeout())
        try:
            return self._sock.recv(bufsize, flags)
        except (TimeoutError, socket.timeout):
            raise TimeoutError("setup timeout expired during artifact download") from None

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        self._sock.settimeout(self._remaining_timeout())
        try:
            return self._sock.recv_into(buffer, nbytes, flags)
        except (TimeoutError, socket.timeout):
            raise TimeoutError("setup timeout expired during artifact download") from None

    def makefile(self, mode: str = "r", buffering: int | None = None, *args: Any, **kwargs: Any) -> Any:
        if "r" in mode and "b" in mode and "w" not in mode and "+" not in mode:
            buf_size = buffering if isinstance(buffering, int) and buffering > 0 else 8192
            self._refs += 1
            return io.BufferedReader(_DeadlineRawIO(self, self._deadline), buffer_size=buf_size)
        return self._sock.makefile(mode, buffering, *args, **kwargs)

    def close(self) -> None:
        self._release_ref()

    def settimeout(self, timeout: float | None) -> None:
        if timeout is None:
            self._sock.settimeout(self._remaining_timeout())
        else:
            self._sock.settimeout(min(float(timeout), self._remaining_timeout()))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def _build_deadline_opener(deadline: float) -> urllib.request.OpenerDirector:
    class _DeadlineHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            raw_sock = _create_deadline_connection((self.host, self.port), deadline, self.source_address)
            self.sock = _DeadlineSocket(raw_sock, deadline)
            if self._tunnel_host:
                self._tunnel()

    class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw_sock = _create_deadline_connection((self.host, self.port), deadline, self.source_address)
            self.sock = _DeadlineSocket(raw_sock, deadline)
            server_hostname = self.host
            if self._tunnel_host:
                server_hostname = self._tunnel_host
                self._tunnel()
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                self.sock.close()
                raise TimeoutError("setup timeout expired before TLS handshake")
            inner = self.sock._sock
            inner.settimeout(min(60.0, max(rem, 0.005)))
            try:
                ssl_sock = self._context.wrap_socket(inner, server_hostname=server_hostname)
            except (TimeoutError, socket.timeout):
                inner.close()
                raise TimeoutError("setup timeout expired during TLS handshake") from None
            self.sock = _DeadlineSocket(ssl_sock, deadline)

    class _DeadlineHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_DeadlineHTTPConnection, req)

    class _DeadlineHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_DeadlineHTTPSConnection, req, context=self._context)

    return urllib.request.build_opener(_DeadlineHTTPHandler(), _DeadlineHTTPSHandler())


def _extract_response_socket(resp: Any) -> Any:
    for attr_chain in (("fp", "raw", "_sock"), ("fp", "_sock"), ("raw", "_sock"), ("_sock",)):
        obj = resp
        for attr in attr_chain:
            obj = getattr(obj, attr, None)
            if obj is None:
                break
        if obj is not None and hasattr(obj, "settimeout"):
            return obj
    return None


def _default_download_to_file(
    url: str,
    dest: pathlib.Path,
    *,
    expected_size: int | None = None,
    deadline: float | None = None,
) -> None:
    if deadline is not None:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise TimeoutError("setup timeout expired before artifact download")
        open_timeout = min(60.0, max(rem, 0.05))
        opener = _build_deadline_opener(deadline)
        open_fn = opener.open
    else:
        open_timeout = 60.0
        open_fn = urllib.request.urlopen

    req = urllib.request.Request(url, headers={"User-Agent": "c2kernel-host-setup"})
    written = 0
    try:
        with open_fn(req, timeout=open_timeout) as resp, open(dest, "wb") as out_f:
            sock = _extract_response_socket(resp)
            # Prefer read1() so each underlying socket recv returns control immediately for absolute deadline checks.
            read_fn = getattr(resp, "read1", resp.read)
            while True:
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        raise TimeoutError("setup timeout expired during artifact download")
                    if sock is not None:
                        try:
                            sock.settimeout(min(60.0, max(rem, 0.005)))
                        except OSError:
                            pass
                chunk = read_fn(65536)
                if not chunk:
                    break
                written += len(chunk)
                if expected_size is not None and written > expected_size:
                    raise ValueError(f"Download stream exceeded declared size limit (expected {expected_size} bytes)")
                out_f.write(chunk)
            out_f.flush()
            os.fsync(out_f.fileno())
    except urllib.error.URLError as err:
        if isinstance(err.reason, (TimeoutError, socket.timeout)):
            raise TimeoutError("setup timeout expired during artifact download") from None
        raise
    except (TimeoutError, socket.timeout):
        raise TimeoutError("setup timeout expired during artifact download") from None


def ensure_lab_cached_artifact(
    lab_dir: pathlib.Path,
    item: dict[str, Any],
    *,
    downloader: Callable[[str, pathlib.Path], None] | None = None,
    deadline: float | None = None,
) -> pathlib.Path:
    """Ensure `(sha256, size, url, filename)` is verified and atomically stored in lab `wheels-mirror/sha256/`."""
    cache_dir = _ensure_lab_subdir_chain(lab_dir, "cache", "wheels-mirror", "sha256")
    digest = item["sha256"]
    expected_size = item["size"]
    final_path = cache_dir / digest

    try:
        st = os.lstat(final_path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Invalid local cache path (not a regular file or is a symlink): {final_path}")
        actual_sha, actual_size = _verify_regular_file_sha_and_size(final_path, deadline=deadline)
        if actual_sha == digest and actual_size == expected_size:
            return final_path
        raise ValueError(
            f"Local cached artifact digest/size mismatch ({final_path}): expected {digest[:12]}/{expected_size}, got {actual_sha[:12]}/{actual_size}"
        )

    if deadline is not None and deadline - time.monotonic() <= 0.0:
        raise TimeoutError("setup timeout expired before artifact download")

    tmp_path = cache_dir / f".tmp.{digest[:12]}.{os.getpid()}.{secrets.token_hex(6)}"
    url = _resolve_artifact_download_url(item)
    try:
        if downloader is None:
            _default_download_to_file(url, tmp_path, expected_size=expected_size, deadline=deadline)
        else:
            downloader(url, tmp_path)
        if deadline is not None and deadline - time.monotonic() <= 0.0:
            raise TimeoutError("setup timeout expired after artifact download")
        os.chmod(tmp_path, 0o600)
        actual_sha, actual_size = _verify_regular_file_sha_and_size(tmp_path, deadline=deadline)
        if actual_size != expected_size:
            raise ValueError(
                f"Downloaded artifact size mismatch ({item['filename']}): expected {expected_size}, got {actual_size}"
            )
        if actual_sha != digest:
            raise ValueError(
                f"Downloaded artifact SHA-256 mismatch ({item['filename']}): expected {digest}, got {actual_sha}"
            )
        try:
            os.link(tmp_path, final_path)
        except FileExistsError:
            win_sha, win_size = _verify_regular_file_sha_and_size(final_path, deadline=deadline)
            if win_sha != digest or win_size != expected_size:
                raise ValueError(f"Concurrent local cache write conflict: {final_path}") from None
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return final_path


def _match_path_map(path: tuple[str, ...], mapping: dict[tuple[str, ...], frozenset[str]]) -> frozenset[str] | None:
    exact = mapping.get(path)
    if exact is not None:
        return exact
    for candidate, allowed in mapping.items():
        if len(candidate) != len(path):
            continue
        if all(c == "*" or c == p for c, p in zip(candidate, path)):
            return allowed
    return None


def _is_preserved_structured_value(
    path: tuple[str, ...],
    value: str,
    verified_identities: dict[tuple[str, ...], frozenset[str]] | None = None,
) -> bool:
    allowed_enum = _match_path_map(path, _STRUCTURED_ENUM_PATHS)
    if allowed_enum is not None:
        return value in allowed_enum
    if path in _REQUEST_ID_PATHS and _GENERATED_REQUEST_ID_RE.fullmatch(value):
        return True
    if path in _TIMESTAMP_PATHS and _ISO_UTC_TS_RE.fullmatch(value):
        return True
    if verified_identities:
        allowed_id = _match_path_map(path, verified_identities)
        if allowed_id is not None:
            return value in allowed_id
    return False


def _sanitize_dict_key(
    parent_path: tuple[str, ...],
    raw_key: Any,
    secret: str,
    existing: dict[str, Any],
    valid_device_keys: frozenset[str] | None,
    schema_keys_by_parent: dict[tuple[str, ...], frozenset[str]],
) -> tuple[str, str, bool]:
    """Preserve fixed schema keys ONLY at their schema parent path, plus validated physical device IDs
    at device-map paths; scrub all free-form diagnostic keys and disambiguate redaction collisions.
    """
    orig = str(raw_key)
    allowed_keys = _match_path_map(parent_path, schema_keys_by_parent)
    is_schema_key = allowed_keys is not None and orig in allowed_keys
    is_valid_device_key = (
        parent_path in _DEVICE_MAP_PARENTS
        and orig.isdigit()
        and (valid_device_keys is not None and orig in valid_device_keys)
    )
    if is_schema_key or is_valid_device_key:
        out_key = orig
    else:
        out_key = probe.redact_text(orig, secret)
    if out_key in existing:
        suffix = 2
        while f"{out_key}#{suffix}" in existing:
            suffix += 1
        out_key = f"{out_key}#{suffix}"
    return orig, out_key, (is_schema_key or is_valid_device_key)


def _extract_device_keys(container: dict[str, Any]) -> frozenset[str] | None:
    for field in ("resolved_devices", "verified_devices"):
        raw = container.get(field)
        if isinstance(raw, list):
            return frozenset(str(d) for d in raw if type(d) is int and d >= 0)
    return None


def _redact_node(
    value: Any,
    secret: str,
    *,
    path: tuple[str, ...] = (),
    verified_identities: dict[tuple[str, ...], frozenset[str]] | None = None,
    valid_device_keys: frozenset[str] | None = None,
    schema_keys_by_parent: dict[tuple[str, ...], frozenset[str]] = _SCHEMA_KEYS_BY_PARENT,
) -> Any:
    """Recursively scrub free-text values and non-schema keys, preserving ONLY validated enums/identities."""
    if isinstance(value, dict):
        local_dev_keys = _extract_device_keys(value)
        effective_dev_keys = local_dev_keys if local_dev_keys is not None else valid_device_keys
        out: dict[str, Any] = {}
        for k, v in value.items():
            orig_k, safe_k, preserved_key = _sanitize_dict_key(
                path, k, secret, out, effective_dev_keys, schema_keys_by_parent
            )
            next_path = path + (orig_k if preserved_key else safe_k,)
            out[safe_k] = _redact_node(
                v,
                secret,
                path=next_path,
                verified_identities=verified_identities,
                valid_device_keys=effective_dev_keys,
                schema_keys_by_parent=schema_keys_by_parent,
            )
        return out
    if isinstance(value, list):
        return [
            _redact_node(
                item,
                secret,
                path=path + ("*",),
                verified_identities=verified_identities,
                valid_device_keys=valid_device_keys,
                schema_keys_by_parent=schema_keys_by_parent,
            )
            for item in value
        ]
    if isinstance(value, str):
        if _is_preserved_structured_value(path, value, verified_identities):
            return value
        return probe.redact_text(value, secret)
    return value


def _redact_report_values(
    report: dict[str, Any],
    secret: str | None,
    *,
    verified_identities: dict[tuple[str, ...], frozenset[str]] | None = None,
    profile_schema_keys: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (),
) -> dict[str, Any]:
    if not secret:
        return dict(report)
    schema_map = _expand_profile_schema_keys(profile_schema_keys) if profile_schema_keys else _SCHEMA_KEYS_BY_PARENT
    return _redact_node(
        report,
        secret,
        verified_identities=verified_identities,
        schema_keys_by_parent=schema_map,
    )


def _kill_proc_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _try_parse_drain_unconfirmed_line(raw_bytes: bytes, expected_request_id: str) -> dict[str, Any] | None:
    nl = raw_bytes.find(b"\n")
    if nl == -1:
        return None
    first_line = raw_bytes[:nl].decode("utf-8", errors="replace").strip()
    if not first_line:
        return None
    try:
        obj = json.loads(first_line)
    except json.JSONDecodeError:
        return None
    if (
        isinstance(obj, dict)
        and obj.get("request_id") == expected_request_id
        and obj.get("status") == "failed"
        and obj.get("reason") == "drain_unconfirmed"
        and obj.get("drain_unconfirmed") is True
    ):
        return obj
    return None


def _drain_stream_scrubbed(
    stream,
    scrubber: probe._BoundedSecretScrubber,
    raw_capture: bytearray | None = None,
    raw_limit: int = 262144,
    *,
    early_drain_request_id: str | None = None,
    early_drain_event: threading.Event | None = None,
    early_drain_box: list[dict[str, Any]] | None = None,
) -> None:
    read_fn = getattr(stream, "read1", stream.read)
    try:
        while True:
            chunk = read_fn(8192)
            if not chunk:
                break
            scrubber.feed_bytes(chunk)
            if raw_capture is not None and len(raw_capture) < raw_limit:
                raw_capture.extend(chunk[: raw_limit - len(raw_capture)])
                if (
                    early_drain_request_id
                    and early_drain_event is not None
                    and early_drain_box is not None
                    and not early_drain_event.is_set()
                    and b"\n" in raw_capture
                ):
                    parsed_early = _try_parse_drain_unconfirmed_line(bytes(raw_capture), early_drain_request_id)
                    if parsed_early is not None:
                        early_drain_box.append(parsed_early)
                        early_drain_event.set()
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _write_stdin_and_close(stream, payload_bytes: bytes) -> None:
    try:
        view = memoryview(payload_bytes)
        offset = 0
        chunk_size = 65536
        while offset < len(view):
            stream.write(view[offset : offset + chunk_size])
            offset += chunk_size
        stream.flush()
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _run_ssh_json(
    record: dict[str, Any],
    known_hosts: pathlib.Path,
    remote_cmd: str,
    payload: dict[str, Any],
    *,
    deadline: float,
    ssh_executable: str = "ssh",
    early_drain_request_id: str | None = None,
) -> tuple[int, dict[str, Any] | None, str, str, bool]:
    """Execute remote command over `ssh -T`, feeding JSON on a writer thread under one monotonic deadline.

    When `early_drain_request_id` is set and the remote supervisor emits a complete matching
    `drain_unconfirmed` JSON line before remaining alive to hold locks, returns that parsed notice
    cleanly without waiting until deadline expiry (and detaches local SSH while remote holds locks).
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        return -1, None, "", "setup timeout expired before launching ssh", True

    argv = transport.ssh_exec_command(record, remote_cmd, known_hosts=known_hosts, ssh_executable=ssh_executable)
    env = transport.child_env(record)
    secret = record.get("password")
    out_scrubber = probe._BoundedSecretScrubber(secret, max_bytes=16384)
    err_scrubber = probe._BoundedSecretScrubber(secret, max_bytes=16384)
    raw_out = bytearray()
    payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    early_event = threading.Event() if early_drain_request_id else None
    early_box: list[dict[str, Any]] = []

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
    )
    t_in = threading.Thread(target=_write_stdin_and_close, args=(proc.stdin, payload_bytes), daemon=True)
    t_out = threading.Thread(
        target=_drain_stream_scrubbed,
        args=(proc.stdout, out_scrubber, raw_out),
        kwargs={
            "early_drain_request_id": early_drain_request_id,
            "early_drain_event": early_event,
            "early_drain_box": early_box,
        },
        daemon=True,
    )
    t_err = threading.Thread(target=_drain_stream_scrubbed, args=(proc.stderr, err_scrubber, None), daemon=True)
    t_out.start()
    t_err.start()
    t_in.start()

    timed_out = False
    early_drain_obj: dict[str, Any] | None = None
    try:
        while True:
            if early_event is not None and early_event.is_set():
                early_drain_obj = early_box[0]
                _kill_proc_group(proc)
                try:
                    if proc.stdin is not None:
                        proc.stdin.close()
                except OSError:
                    pass
                proc.wait()
                break
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                timed_out = True
                _kill_proc_group(proc)
                try:
                    if proc.stdin is not None:
                        proc.stdin.close()
                except OSError:
                    pass
                proc.wait()
                break
            step_wait = min(0.05, rem) if early_event is not None else rem
            try:
                proc.wait(timeout=max(step_wait, 0.001))
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        t_in.join(timeout=2.0)
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

    out_text = out_scrubber.finish()
    err_text = err_scrubber.finish()

    if early_drain_obj is not None:
        return 1, early_drain_obj, out_text, err_text, False
    if timed_out and early_drain_request_id and raw_out:
        late_drain = _try_parse_drain_unconfirmed_line(bytes(raw_out), early_drain_request_id)
        if late_drain is not None:
            return 1, late_drain, out_text, err_text, False

    parsed = None
    if not timed_out and raw_out:
        raw_text = bytes(raw_out).decode("utf-8", errors="replace").strip()
        try:
            candidate = json.loads(raw_text)
            if isinstance(candidate, dict):
                parsed = candidate
        except json.JSONDecodeError:
            parsed = None
    return proc.returncode if proc.returncode is not None else -1, parsed, out_text, err_text, timed_out


def _upload_blob_ssh(
    record: dict[str, Any],
    known_hosts: pathlib.Path,
    work_root: str,
    local_blob: pathlib.Path,
    digest: str,
    expected_size: int,
    *,
    deadline: float,
    expected_volume: dict[str, Any] | None = None,
    ssh_executable: str = "ssh",
) -> dict[str, Any]:
    """Stream one verified blob file directly over `ssh -T` stdin to `receive-blob`."""
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        return {"ok": False, "reason": "upload_timeout", "error": f"setup timeout expired before uploading {digest[:12]}"}

    extra_args = [
        "--work-root",
        work_root,
        "--digest",
        digest,
        "--size",
        str(expected_size),
    ]
    vol = expected_volume or {}
    if vol.get("expected_mountpoint"):
        extra_args.extend(["--expected-mountpoint", str(vol["expected_mountpoint"])])
    if vol.get("expected_fstype"):
        extra_args.extend(["--expected-fstype", str(vol["expected_fstype"])])
    if vol.get("expected_mount_dev") is not None:
        extra_args.extend(["--expected-mount-dev", str(vol["expected_mount_dev"])])
    if vol.get("expected_mount_ino") is not None:
        extra_args.extend(["--expected-mount-ino", str(vol["expected_mount_ino"])])
    if vol.get("expected_anchor_path"):
        extra_args.extend(["--expected-anchor-path", str(vol["expected_anchor_path"])])
    if vol.get("expected_anchor_dev") is not None:
        extra_args.extend(["--expected-anchor-dev", str(vol["expected_anchor_dev"])])
    if vol.get("expected_anchor_ino") is not None:
        extra_args.extend(["--expected-anchor-ino", str(vol["expected_anchor_ino"])])
    remote_cmd = build_remote_setup_command("receive-blob", *extra_args)
    argv = transport.ssh_exec_command(record, remote_cmd, known_hosts=known_hosts, ssh_executable=ssh_executable)
    env = transport.child_env(record)
    secret = record.get("password")
    out_scrubber = probe._BoundedSecretScrubber(secret, max_bytes=16384)
    err_scrubber = probe._BoundedSecretScrubber(secret, max_bytes=16384)
    raw_out = bytearray()

    with open(local_blob, "rb") as src_file:
        proc = subprocess.Popen(
            argv,
            stdin=src_file,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
        t_out = threading.Thread(target=_drain_stream_scrubbed, args=(proc.stdout, out_scrubber, raw_out), daemon=True)
        t_err = threading.Thread(target=_drain_stream_scrubbed, args=(proc.stderr, err_scrubber, None), daemon=True)
        t_out.start()
        t_err.start()
        timed_out = False
        try:
            proc.wait(timeout=max(deadline - time.monotonic(), 0.001))
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_proc_group(proc)
            proc.wait()
        finally:
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

    err_text = err_scrubber.finish()
    if timed_out:
        return {"ok": False, "reason": "upload_timeout", "error": f"upload timed out for {digest[:12]}: {err_text}"}
    raw_text = bytes(raw_out).decode("utf-8", errors="replace").strip()
    try:
        parsed = json.loads(raw_text) if raw_text else None
    except json.JSONDecodeError:
        parsed = None
    if proc.returncode != 0 or not isinstance(parsed, dict) or parsed.get("ok") is not True:
        raw_err = parsed.get("error") if isinstance(parsed, dict) else None
        raw_reason = parsed.get("reason") if isinstance(parsed, dict) else None
        reason = raw_reason if isinstance(raw_reason, str) and raw_reason in _ALLOWED_UPLOAD_REASONS else "upload_failed"
        return {
            "ok": False,
            "reason": reason,
            "error": (raw_err if isinstance(raw_err, str) else None)
            or err_text
            or out_scrubber.finish()
            or f"upload ssh exited {proc.returncode}",
        }
    if parsed.get("digest") != digest or parsed.get("size") != expected_size:
        return {"ok": False, "reason": "upload_ack_mismatch", "error": "remote ack digest/size mismatch"}
    published = parsed.get("published")
    if published not in ("created", "reused"):
        return {"ok": False, "reason": "upload_ack_mismatch", "error": "remote ack published enum invalid"}
    return {"ok": True, "published": published, "digest": digest, "size": expected_size}


def _write_local_report(lab_dir: pathlib.Path, host_name: str, request_id: str, redacted_report: dict[str, Any]) -> pathlib.Path:
    reports_dir = _ensure_lab_subdir_chain(lab_dir, "state", "host-setup")
    final_path = reports_dir / f"{host_name}-{request_id}.json"
    tmp_path = reports_dir / f".{host_name}-{request_id}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    raw = (json.dumps(redacted_report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, final_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    finally:
        if fd is not None:
            os.close(fd)
    return final_path


def _collect_all_artifacts(identity: profiles.ProfileIdentity) -> list[dict[str, Any]]:
    uv_art = identity.uv_artifact
    py_art = identity.python_artifact
    items: list[dict[str, Any]] = [
        {
            "kind": "uv",
            "filename": uv_art.filename,
            "url": uv_art.url,
            "sha256": uv_art.sha256,
            "size": uv_art.size,
        },
        {
            "kind": "python",
            "filename": py_art.filename,
            "url": py_art.url,
            "sha256": py_art.sha256,
            "size": py_art.size,
        },
    ]
    for wheel in identity.install_plan.wheels:
        items.append(
            {
                "kind": "wheel",
                "name": wheel.name,
                "version": wheel.version,
                "filename": wheel.filename,
                "url": wheel.url,
                "sha256": wheel.sha256,
                "size": wheel.size,
            }
        )
    return items


def _build_apply_payload(
    identity: profiles.ProfileIdentity,
    work_root: str,
    devices: list[int] | None,
    request_id: str,
    timeout_sec: float,
    min_free_bytes: int,
    *,
    expected_volume: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build Phase B apply payload strictly from the in-memory `ProfileIdentity` snapshot."""
    prof = identity.profile
    vol = expected_volume or {}
    return {
        "work_root": work_root,
        "stack_id": prof.stack_id,
        "stack_version": identity.stack_version,
        "recipe_sha256": identity.recipe_sha256,
        "lock_sha256": identity.lock_sha256,
        "request_id": request_id,
        "devices": devices,
        "timeout_sec": timeout_sec,
        "min_free_bytes": min_free_bytes,
        "expected_mountpoint": vol.get("expected_mountpoint"),
        "expected_fstype": vol.get("expected_fstype"),
        "expected_mount_dev": vol.get("expected_mount_dev"),
        "expected_mount_ino": vol.get("expected_mount_ino"),
        "expected_anchor_path": vol.get("expected_anchor_path"),
        "expected_anchor_dev": vol.get("expected_anchor_dev"),
        "expected_anchor_ino": vol.get("expected_anchor_ino"),
        "visibility_env_vars": list(prof.visibility_env_vars),
        "uv_artifact": asdict(identity.uv_artifact),
        "python_artifact": asdict(identity.python_artifact),
        "wheels": [asdict(w) for w in identity.install_plan.wheels],
        "post_sync_overlays": list(identity.install_plan.post_sync_overlays),
        "pyproject_text": identity.pyproject_text,
        "lock_text": identity.lock_text,
        "install_plan_text": identity.install_plan_text,
        "activate_prelude_text": identity.activate_prelude_text,
        "preflight_script": identity.preflight_script_text,
        "smoke_script_text": identity.smoke_script_text,
    }


def _is_valid_ready_state(
    state: Any,
    *,
    expected_stack_id: str | None = None,
    expected_recipe_sha256: str | None = None,
    expected_request_id: str | None = None,
) -> bool:
    if not isinstance(state, dict):
        return False
    if state.get("status") != "ready":
        return False
    if expected_stack_id is not None and state.get("stack_id") != expected_stack_id:
        return False
    if expected_recipe_sha256 is not None and state.get("recipe_sha256") != expected_recipe_sha256:
        return False
    st_req = state.get("request_id")
    if not isinstance(st_req, str) or not _GENERATED_REQUEST_ID_RE.fullmatch(st_req):
        return False
    if expected_request_id is not None and st_req != expected_request_id:
        return False
    return True


def _extract_volume_expectations(disk: dict[str, Any]) -> dict[str, Any]:
    raw_fstype = disk.get("fstype")
    return {
        "expected_mountpoint": disk["mountpoint"],
        "expected_fstype": raw_fstype if isinstance(raw_fstype, str) else None,
        "expected_mount_dev": disk["mount_dev"],
        "expected_mount_ino": disk["mount_ino"],
        "expected_anchor_path": disk["anchor_path"],
        "expected_anchor_dev": disk["anchor_dev"],
        "expected_anchor_ino": disk["anchor_ino"],
    }


def _validate_inspect_reply(
    rc: int,
    res: dict[str, Any] | None,
    timed_out: bool,
    *,
    expected_stack_id: str | None = None,
    expected_recipe_sha256: str | None = None,
) -> tuple[bool, str]:
    """Strictly validate exact booleans, volume identity, and ready-state consistency on inspect replies."""
    if timed_out:
        return False, "inspect_timeout"
    if rc != 0 or not isinstance(res, dict):
        return False, f"inspect_non_json_or_rc ({rc})"
    if res.get("ok") is not True:
        return False, "inspect_ok_not_true"
    for bkey in ("preflight_ok", "verified_ready_matches", "same_recipe_drift_candidate"):
        if type(res.get(bkey)) is not bool:
            return False, f"inspect_{bkey}_not_bool"
    if not isinstance(res.get("work_root_status"), str):
        return False, "inspect_missing_work_root_status"
    disk = res.get("disk")
    if (
        not isinstance(disk, dict)
        or type(disk.get("free_bytes")) is not int
        or not isinstance(disk.get("mountpoint"), str)
        or type(disk.get("mount_dev")) is not int
        or type(disk.get("mount_ino")) is not int
        or not isinstance(disk.get("anchor_path"), str)
        or type(disk.get("anchor_dev")) is not int
        or type(disk.get("anchor_ino")) is not int
    ):
        return False, "inspect_invalid_disk"
    if not isinstance(res.get("preflight"), dict):
        return False, "inspect_invalid_preflight"
    state = res.get("state")
    if state is not None and not isinstance(state, dict):
        return False, "inspect_invalid_state"
    state_req_id = res.get("state_request_id")
    if state_req_id is not None and not isinstance(state_req_id, str):
        return False, "inspect_invalid_state_request_id"
    if isinstance(state, dict) and state_req_id is not None and state.get("request_id") != state_req_id:
        return False, "inspect_state_request_id_mismatch"
    if res["verified_ready_matches"]:
        if not res["preflight_ok"]:
            return False, "inspect_ready_without_preflight"
        if res["work_root_status"] != "valid":
            return False, "inspect_ready_invalid_work_root"
        if res.get("state_status") != "present":
            return False, "inspect_ready_missing_state_status"
        if not isinstance(state_req_id, str) or not _GENERATED_REQUEST_ID_RE.fullmatch(state_req_id):
            return False, "inspect_ready_invalid_state_request_id"
        if not _is_valid_ready_state(
            state,
            expected_stack_id=expected_stack_id,
            expected_recipe_sha256=expected_recipe_sha256,
            expected_request_id=state_req_id,
        ):
            return False, "inspect_ready_state_mismatch"
    missing = res.get("missing_digests")
    if missing is not None and (not isinstance(missing, list) or not all(isinstance(d, str) for d in missing)):
        return False, "inspect_invalid_missing_digests"
    return True, ""


def _validate_phase_b_reply(
    rc: int,
    b_res: dict[str, Any] | None,
    timed_out: bool,
    *,
    expected_request_id: str,
    expected_stack_id: str,
    expected_recipe_sha256: str,
    artifact_by_sha: dict[str, dict[str, Any]],
) -> tuple[bool, dict[str, Any] | None, str]:
    """Validate Phase B reply with strict type and outcome-specific consistency invariants."""
    if timed_out:
        return False, None, "phase_b_timed_out"
    if not isinstance(b_res, dict):
        return False, None, "phase_b_non_json_reply"
    if b_res.get("request_id") != expected_request_id:
        return False, None, f"phase_b_request_id_mismatch (got {b_res.get('request_id')!r})"

    status = b_res.get("status")
    if not isinstance(status, str) or status not in _ALLOWED_PHASE_B_STATUSES:
        return False, None, f"phase_b_invalid_status ({status!r})"

    reason = b_res.get("reason")
    persisted = b_res.get("persisted_state_status")
    if persisted is not None and (not isinstance(persisted, str) or persisted not in _ALLOWED_PERSISTED_STATES):
        return False, None, f"phase_b_invalid_persisted_state ({persisted!r})"

    if status in ("ok", "reused"):
        if rc != 0:
            return False, None, f"phase_b_rc_mismatch (status={status}, rc={rc})"
        if persisted != "ready":
            return False, None, f"phase_b_{status}_not_ready ({persisted!r})"
        if b_res.get("drain_unconfirmed") not in (None, False):
            return False, None, f"phase_b_{status}_with_unconfirmed_drain"
        if b_res.get("cleanup_error") is not None or b_res.get("state_write_error") is not None:
            return False, None, f"phase_b_{status}_with_error_fields"
        if b_res.get("retained_stage_dirs") not in (None, []):
            return False, None, f"phase_b_{status}_with_retained_stage_dirs"
        if status == "ok":
            if not isinstance(reason, str) or reason not in _ALLOWED_OK_REASONS:
                return False, None, f"phase_b_invalid_ok_reason ({reason!r})"
            state_req_expected = expected_request_id
        else:
            if reason != "already_ready":
                return False, None, f"phase_b_invalid_reused_reason ({reason!r})"
            obs_id = b_res.get("observed_ready_request_id")
            if not isinstance(obs_id, str) or not _GENERATED_REQUEST_ID_RE.fullmatch(obs_id):
                return False, None, "phase_b_invalid_observed_ready_request_id"
            state_req_expected = obs_id
        if not _is_valid_ready_state(
            b_res.get("state"),
            expected_stack_id=expected_stack_id,
            expected_recipe_sha256=expected_recipe_sha256,
            expected_request_id=state_req_expected,
        ):
            return False, None, f"phase_b_{status}_state_mismatch"
    elif status == "needs_upload":
        if rc != 0:
            return False, None, f"phase_b_rc_mismatch (status=needs_upload, rc={rc})"
        if reason != "missing_cached_artifacts":
            return False, None, f"phase_b_invalid_needs_upload_reason ({reason!r})"
        missing = b_res.get("missing_digests")
        if not isinstance(missing, list) or not missing or not all(isinstance(d, str) and d in artifact_by_sha for d in missing):
            return False, None, "phase_b_invalid_missing_digests"
        disk = b_res.get("disk")
        if not isinstance(disk, dict) or type(disk.get("free_bytes")) is not int:
            return False, None, "phase_b_needs_upload_missing_disk"
    elif status == "busy":
        if rc == 0:
            return False, None, "phase_b_rc_mismatch (status=busy, rc=0)"
        if not isinstance(reason, str) or reason not in _ALLOWED_BUSY_REASONS:
            return False, None, f"phase_b_invalid_busy_reason ({reason!r})"
    elif status == "failed":
        if rc == 0:
            return False, None, "phase_b_rc_mismatch (status=failed, rc=0)"
        if b_res.get("drain_unconfirmed") is not None and type(b_res.get("drain_unconfirmed")) is not bool:
            return False, None, "phase_b_invalid_drain_unconfirmed"
        retained = b_res.get("retained_stage_dirs")
        if retained is not None and (not isinstance(retained, list) or not all(isinstance(p, str) for p in retained)):
            return False, None, "phase_b_invalid_retained_stage_dirs"

    sanitized: dict[str, Any] = {}
    for key in _ALLOWED_PHASE_B_KEYS:
        if key in b_res:
            sanitized[key] = b_res[key]

    if status == "failed":
        raw_reason = sanitized.get("reason")
        if not isinstance(raw_reason, str) or raw_reason not in _ALLOWED_FAILURE_REASONS:
            sanitized["reason"] = "remote_error"
            extra_note = f"unexpected remote reason: {raw_reason!r}"
            existing_err = sanitized.get("error")
            sanitized["error"] = f"{existing_err}; {extra_note}" if existing_err else extra_note
    return True, sanitized, ""


def _check_upload_disk_space(
    disk: dict[str, Any] | None,
    missing_digests: list[str],
    artifact_by_sha: dict[str, dict[str, Any]],
    install_margin_bytes: int,
) -> tuple[bool, int, int]:
    missing_bytes = sum(artifact_by_sha[d]["size"] for d in missing_digests if d in artifact_by_sha)
    max_blob = max((artifact_by_sha[d]["size"] for d in missing_digests if d in artifact_by_sha), default=0)
    needed_bytes = missing_bytes + 2 * max_blob + install_margin_bytes
    free_bytes = int((disk or {}).get("free_bytes", 0))
    return free_bytes >= needed_bytes, free_bytes, needed_bytes


def _upload_missing_digests(
    lab_dir: pathlib.Path,
    record: dict[str, Any],
    known_hosts: pathlib.Path,
    work_root: str,
    artifact_by_sha: dict[str, dict[str, Any]],
    missing_digests: list[str],
    deadline: float,
    *,
    expected_volume: dict[str, Any] | None = None,
    downloader: Callable[[str, pathlib.Path], None] | None,
    ssh_executable: str,
) -> tuple[bool, list[dict[str, Any]], dict[str, Any] | None]:
    uploaded: list[dict[str, Any]] = []
    for digest in missing_digests:
        item = artifact_by_sha.get(digest)
        if item is None:
            return False, uploaded, {"reason": "unknown_missing_digest", "error": f"unknown digest {digest}"}
        if deadline - time.monotonic() <= 0.0:
            return False, uploaded, {"reason": "timeout", "error": "setup timeout expired before uploading all artifacts"}
        try:
            local_blob = ensure_lab_cached_artifact(lab_dir, item, downloader=downloader, deadline=deadline)
        except TimeoutError as error:
            return False, uploaded, {"reason": "timeout", "error": str(error)}
        if deadline - time.monotonic() <= 0.0:
            return False, uploaded, {"reason": "timeout", "error": "setup timeout expired before uploading artifact"}
        ack = _upload_blob_ssh(
            record,
            known_hosts,
            work_root,
            local_blob,
            digest,
            item["size"],
            deadline=deadline,
            expected_volume=expected_volume,
            ssh_executable=ssh_executable,
        )
        if not ack.get("ok"):
            return False, uploaded, ack
        uploaded.append(
            {
                "filename": item["filename"],
                "digest": digest,
                "size": item["size"],
                "published": ack["published"],
            }
        )
    return True, uploaded, None


def setup_host(
    host_name: str,
    *,
    profile_override: str | None = None,
    lab_dir: str | pathlib.Path | None = None,
    check_only: bool = False,
    timeout: int = DEFAULT_SETUP_TIMEOUT,
    on_start: Callable[[str], None] | None = None,
    downloader: Callable[[str, pathlib.Path], None] | None = None,
    ssh_executable: str = "ssh",
    profile_identity: profiles.ProfileIdentity | None = None,
    min_free_bytes: int | None = None,
) -> dict[str, Any]:
    """Inspect a remote host, upload missing cached artifacts, apply the runtime stack, and write a local report."""
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("timeout must be a positive integer")

    _parse_artifact_mirrors()
    resolved_lab = hosts.resolve_lab_dir(lab_dir)
    record = hosts.host_record(host_name, lab_dir=resolved_lab)
    if record.get("password"):
        transport.check_local_openssh(ssh_executable=ssh_executable)
    work_root = record.get("work_root")
    if not work_root:
        raise ValueError(f"[hosts.{host_name}] is missing required field work_root (configure it in hosts.toml)")
    profile_name = profile_override or record.get("profile")
    if not profile_name:
        raise ValueError(f"[hosts.{host_name}] has no configured profile and --profile was not provided")
    hosts.validate_profile_name(profile_name, "--profile")

    identity = profile_identity if profile_identity is not None else profiles.get_profile(profile_name)
    if identity.profile.name != profile_name:
        raise ValueError(f"Profile name mismatch: {identity.profile.name} != {profile_name}")

    known_hosts = transport.ensure_known_hosts(resolved_lab)
    request_id = generate_request_id()
    if on_start is not None:
        on_start(request_id)

    secret = record.get("password")
    deadline = time.monotonic() + float(timeout)
    artifacts = _collect_all_artifacts(identity)
    artifact_by_sha = {a["sha256"]: a for a in artifacts}
    install_margin_bytes = (
        int(min_free_bytes) if min_free_bytes is not None else compute_install_margin_bytes(identity)
    )

    authoritative_meta: dict[str, Any] = {
        "schema_version": 1,
        "request_id": request_id,
        "host": host_name,
        "profile": identity.profile.name,
        "profile_overridden": bool(profile_override),
        "stack_id": identity.profile.stack_id,
        "stack_version": identity.stack_version,
        "work_root": work_root,
        "recipe_sha256": identity.recipe_sha256,
        "lock_sha256": identity.lock_sha256,
        "check_only": check_only,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    artifact_digests = frozenset(artifact_by_sha.keys())
    artifact_filenames = frozenset(a["filename"] for a in artifacts)
    target_report_path_str = str(hosts.setup_reports_dir(resolved_lab) / f"{host_name}-{request_id}.json")

    def _build_verified_identities(finished_at: str, result: dict[str, Any]) -> dict[tuple[str, ...], frozenset[str]]:
        ids: dict[tuple[str, ...], frozenset[str]] = {
            ("host",): frozenset({host_name}),
            ("profile",): frozenset({identity.profile.name}),
            ("stack_id",): frozenset({identity.profile.stack_id}),
            ("stack_version",): frozenset({identity.stack_version}),
            ("request_id",): frozenset({request_id}),
            ("work_root",): frozenset({work_root}),
            ("recipe_sha256",): frozenset({identity.recipe_sha256}),
            ("lock_sha256",): frozenset({identity.lock_sha256}),
            ("started_at",): frozenset({authoritative_meta["started_at"]}),
            ("finished_at",): frozenset({finished_at}),
            ("report_path",): frozenset({target_report_path_str}),
            ("target_report_path",): frozenset({target_report_path_str}),
            ("missing_digests", "*"): artifact_digests,
            ("present_digests", "*"): artifact_digests,
            ("uploaded", "*", "filename"): artifact_filenames,
            ("uploaded", "*", "digest"): artifact_digests,
            ("inspect", "work_root"): frozenset({work_root}),
            ("inspect", "missing_digests", "*"): artifact_digests,
            ("inspect", "present_digests", "*"): artifact_digests,
        }
        raw_retained = result.get("retained_stage_dirs")
        if isinstance(raw_retained, list):
            valid_retained = frozenset(
                p for p in raw_retained if isinstance(p, str) and _is_valid_retained_stage_path(p, work_root)
            )
            if valid_retained:
                ids[("retained_stage_dirs", "*")] = valid_retained
        for prefix in (("state",), ("abandoned_state",), ("inspect", "state")):
            ids[prefix + ("stack_id",)] = frozenset({identity.profile.stack_id})
            ids[prefix + ("stack_version",)] = frozenset({identity.stack_version})
            ids[prefix + ("recipe_sha256",)] = frozenset({identity.recipe_sha256})
            ids[prefix + ("lock_sha256",)] = frozenset({identity.lock_sha256})
            ids[prefix + ("request_id",)] = frozenset({request_id})
        return ids

    def _finalize(result: dict[str, Any], *, write_report: bool = True) -> dict[str, Any]:
        full = dict(result)
        full.update(authoritative_meta)
        finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        full["finished_at"] = finished_at
        full = _redact_report_values(
            full,
            secret,
            verified_identities=_build_verified_identities(finished_at, full),
            profile_schema_keys=identity.profile.report_schema_keys,
        )
        if not write_report:
            return full
        try:
            report_path = _write_local_report(resolved_lab, host_name, request_id, full)
            full["report_path"] = str(report_path)
            return full
        except (OSError, ValueError) as write_err:
            if full.get("status") in ("ok", "reused"):
                full["remote_status"] = full["status"]
                full["status"] = "report_write_failed"
                full["reason"] = "local_report_write_failed"
            full["report_write_error"] = probe.redact_text(str(write_err), secret) if secret else str(write_err)
            full["target_report_path"] = target_report_path_str
            return full

    # Phase A: strictly read-only remote inspect.
    inspect_payload = {
        "work_root": work_root,
        "stack_id": identity.profile.stack_id,
        "recipe_sha256": identity.recipe_sha256,
        "lock_sha256": identity.lock_sha256,
        "devices": record.get("devices"),
        "visibility_env_vars": list(identity.profile.visibility_env_vars),
        "check_blobs": not check_only,
        "preflight_script": identity.preflight_script_text,
        "required_artifacts": [{"sha256": a["sha256"], "size": a["size"]} for a in artifacts],
    }
    inspect_deadline = min(deadline, time.monotonic() + 60.0)
    rc, inspect_res, out_txt, err_txt, timed_out = _run_ssh_json(
        record,
        known_hosts,
        build_remote_setup_command("inspect"),
        inspect_payload,
        deadline=inspect_deadline,
        ssh_executable=ssh_executable,
    )
    ok_inspect, inspect_err = _validate_inspect_reply(
        rc,
        inspect_res,
        timed_out,
        expected_stack_id=identity.profile.stack_id,
        expected_recipe_sha256=identity.recipe_sha256,
    )
    if not ok_inspect or inspect_res is None:
        return _finalize(
            {
                "status": "failed",
                "reason": "inspect_timeout" if timed_out else "inspect_failed",
                "error": err_txt or out_txt or f"inspect invalid ({inspect_err}, rc={rc})",
                "preflight_ok": False,
                "verified_ready_matches": False,
                "state_request_id": None,
                "persisted_state_status": None,
            },
            write_report=not check_only,
        )

    if check_only:
        pf_ok = inspect_res["preflight_ok"]
        ready_ok = inspect_res["verified_ready_matches"]
        st_obj = inspect_res.get("state")
        return _finalize(
            {
                "status": "ok" if (pf_ok and ready_ok) else "not_ready",
                "preflight_ok": pf_ok,
                "verified_ready_matches": ready_ok,
                "state_request_id": inspect_res.get("state_request_id") if isinstance(inspect_res.get("state_request_id"), str) else None,
                "persisted_state_status": st_obj.get("status") if isinstance(st_obj, dict) and isinstance(st_obj.get("status"), str) else None,
                "work_root_status": inspect_res["work_root_status"],
                "disk": inspect_res["disk"],
                "preflight": inspect_res["preflight"],
            },
            write_report=False,
        )

    wr_status = inspect_res["work_root_status"]
    state_status = inspect_res.get("state_status")
    st_obj = inspect_res.get("state")
    prior_state_status = st_obj.get("status") if isinstance(st_obj, dict) and isinstance(st_obj.get("status"), str) else None
    if wr_status not in ("valid", "missing_root", "empty_root"):
        return _finalize(
            {
                "status": "failed",
                "reason": "invalid_work_root",
                "error": f"refusing work_root ({wr_status}): {inspect_res.get('work_root_detail')}",
                "persisted_state_status": prior_state_status,
                "inspect": inspect_res,
            }
        )

    if not inspect_res["preflight_ok"]:
        return _finalize(
            {
                "status": "failed",
                "reason": "preflight_failed",
                "error": inspect_res["preflight"].get("error", "preflight check failed"),
                "persisted_state_status": prior_state_status,
                "inspect": inspect_res,
            }
        )

    # Carry preflight-verified backing volume identity (mountpoint, fstype, mount dev/ino, anchor path/dev/ino)
    # into adopt, receive-blob, and apply so volume unmounts OR replacement volumes at the same mountpoint are refused.
    expected_volume = _extract_volume_expectations(inspect_res["disk"])

    skip_phase_a_upload = (
        inspect_res["verified_ready_matches"]
        or inspect_res["same_recipe_drift_candidate"]
        or prior_state_status == "building"
        or state_status in ("malformed", "unrecognized_nonempty", "invalid_dir", "inaccessible")
    )

    uploaded_summary: list[dict[str, Any]] = []
    if not skip_phase_a_upload:
        missing = list(inspect_res.get("missing_digests") or [])
        if missing:
            space_ok, free_bytes, needed_bytes = _check_upload_disk_space(
                inspect_res["disk"], missing, artifact_by_sha, install_margin_bytes
            )
            if not space_ok:
                return _finalize(
                    {
                        "status": "failed",
                        "reason": "insufficient_disk_space",
                        "error": f"Remote free disk space {free_bytes} bytes < estimated requirement {needed_bytes} bytes (nothing uploaded; state unchanged)",
                        "disk": inspect_res["disk"],
                        "persisted_state_status": prior_state_status,
                    }
                )
            if wr_status in ("missing_root", "empty_root"):
                adopt_deadline = min(deadline, time.monotonic() + 30.0)
                a_rc, a_res, a_out, a_err, a_to = _run_ssh_json(
                    record,
                    known_hosts,
                    build_remote_setup_command("adopt"),
                    {
                        "work_root": work_root,
                        "request_id": request_id,
                        **expected_volume,
                    },
                    deadline=adopt_deadline,
                    ssh_executable=ssh_executable,
                )
                if a_to or a_rc != 0 or not isinstance(a_res, dict) or a_res.get("ok") is not True:
                    return _finalize(
                        {
                            "status": "failed",
                            "reason": "timeout" if a_to else "adopt_failed",
                            "error": (a_res.get("error") if isinstance(a_res, dict) else None) or a_err or a_out,
                            "persisted_state_status": prior_state_status,
                        }
                    )
            try:
                ok_up, uploaded_summary, up_err = _upload_missing_digests(
                    resolved_lab,
                    record,
                    known_hosts,
                    work_root,
                    artifact_by_sha,
                    missing,
                    deadline,
                    expected_volume=expected_volume,
                    downloader=downloader,
                    ssh_executable=ssh_executable,
                )
            except (OSError, ValueError) as dl_err:
                return _finalize(
                    {
                        "status": "failed",
                        "reason": "artifact_prepare_failed",
                        "error": str(dl_err),
                        "uploaded": uploaded_summary,
                        "persisted_state_status": prior_state_status,
                    }
                )
            if not ok_up:
                return _finalize(
                    {
                        "status": "failed",
                        "reason": (up_err or {}).get("reason", "upload_failed"),
                        "error": (up_err or {}).get("error", "artifact upload failed"),
                        "uploaded": uploaded_summary,
                        "persisted_state_status": prior_state_status,
                    }
                )

    # Phase B: single lock-holding remote supervisor (bounded 1 retry if locked decision needs upload).
    for attempt in range(2):
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return _finalize(
                {
                    "status": "failed",
                    "reason": "timeout",
                    "error": "Timed out before applying the remote runtime setup",
                    "uploaded": uploaded_summary,
                    "persisted_state_status": prior_state_status,
                }
            )
        apply_payload = _build_apply_payload(
            identity,
            work_root,
            record.get("devices"),
            request_id,
            remaining,
            install_margin_bytes,
            expected_volume=expected_volume,
        )
        b_rc, b_res, b_out, b_err, b_to = _run_ssh_json(
            record,
            known_hosts,
            build_remote_setup_command("apply"),
            apply_payload,
            deadline=deadline,
            ssh_executable=ssh_executable,
            early_drain_request_id=request_id,
        )
        valid_reply, sanitized_b, invalid_reason = _validate_phase_b_reply(
            b_rc,
            b_res,
            b_to,
            expected_request_id=request_id,
            expected_stack_id=identity.profile.stack_id,
            expected_recipe_sha256=identity.recipe_sha256,
            artifact_by_sha=artifact_by_sha,
        )
        if not valid_reply or sanitized_b is None:
            return _finalize(
                {
                    "status": "unknown",
                    "reason": "phase_b_reply_lost" if b_to else "phase_b_invalid_reply",
                    "error": (
                        f"Remote setup reply lost, timed out, or malformed ({invalid_reason}, rc={b_rc}): {b_err or b_out or 'no reply'}. "
                        f"Run `c2kernel host setup {host_name} --check-only` (with the same --lab/--profile flags if used) to verify live state: "
                        f"this setup is confirmed only when ReadyMatch is True and StateReqID is {request_id} "
                        f"(or verified_ready_matches=true and state_request_id={request_id} with --json)."
                    ),
                    "uploaded": uploaded_summary,
                    "persisted_state_status": "unknown",
                }
            )

        if sanitized_b.get("status") == "needs_upload":
            if attempt >= 1:
                return _finalize(
                    {
                        "status": "failed",
                        "reason": "concurrent_cache_miss",
                        "error": "Artifacts still missing after re-check under lock; existing stack state preserved, retry host setup",
                        "missing_digests": sanitized_b.get("missing_digests"),
                        "uploaded": uploaded_summary,
                        "persisted_state_status": sanitized_b.get("persisted_state_status"),
                    }
                )
            retry_missing = list(sanitized_b.get("missing_digests") or [])
            retry_margin = int(sanitized_b.get("min_free_bytes") or install_margin_bytes)
            space_ok, free_bytes, needed_bytes = _check_upload_disk_space(
                sanitized_b.get("disk"), retry_missing, artifact_by_sha, retry_margin
            )
            if not space_ok:
                return _finalize(
                    {
                        "status": "failed",
                        "reason": "insufficient_disk_space",
                        "error": f"Remote free disk space after lock re-check {free_bytes} bytes < estimated requirement {needed_bytes} bytes (existing stack state preserved)",
                        "disk": sanitized_b.get("disk"),
                        "uploaded": uploaded_summary,
                        "persisted_state_status": sanitized_b.get("persisted_state_status"),
                    }
                )
            try:
                ok_up, more_up, up_err = _upload_missing_digests(
                    resolved_lab,
                    record,
                    known_hosts,
                    work_root,
                    artifact_by_sha,
                    retry_missing,
                    deadline,
                    expected_volume=expected_volume,
                    downloader=downloader,
                    ssh_executable=ssh_executable,
                )
            except (OSError, ValueError) as dl_err:
                return _finalize(
                    {
                        "status": "failed",
                        "reason": "artifact_prepare_failed",
                        "error": str(dl_err),
                        "uploaded": uploaded_summary,
                        "persisted_state_status": sanitized_b.get("persisted_state_status"),
                    }
                )
            uploaded_summary.extend(more_up)
            if not ok_up:
                return _finalize(
                    {
                        "status": "failed",
                        "reason": (up_err or {}).get("reason", "upload_failed"),
                        "error": (up_err or {}).get("error", "retry upload failed"),
                        "uploaded": uploaded_summary,
                        "persisted_state_status": sanitized_b.get("persisted_state_status"),
                    }
                )
            continue

        sanitized_b["uploaded"] = uploaded_summary
        return _finalize(sanitized_b)

    return _finalize({"status": "failed", "reason": "unexpected_loop_exit", "uploaded": uploaded_summary})


def format_setup_summary(result: dict[str, Any]) -> str:
    status = result.get("status", "unknown")
    lines = [
        f"Host:       {result.get('host')} (profile={result.get('profile')}, stack={result.get('stack_id')}@{result.get('stack_version')})",
        f"Request ID: {result.get('request_id')}",
        f"Outcome:    {status}" + (f" ({result.get('reason')})" if result.get("reason") else ""),
    ]
    if result.get("check_only"):
        lines.append(f"Preflight:  {result.get('preflight_ok')}")
        lines.append(f"ReadyMatch: {result.get('verified_ready_matches')}")
        lines.append(f"StateReqID: {result.get('state_request_id')}")
    else:
        if result.get("observed_ready_request_id"):
            lines.append(f"ReadyReqID: {result.get('observed_ready_request_id')}")
        if result.get("persisted_state_status") is not None:
            lines.append(f"RemoteState:{' ' + str(result.get('persisted_state_status'))}")
        if result.get("state_write_error"):
            lines.append(f"StateErr:   {result.get('state_write_error')}")
        if result.get("cleanup_error"):
            lines.append(f"CleanupErr: {result.get('cleanup_error')}")
        if result.get("drain_unconfirmed"):
            lines.append("Drain:      UNCONFIRMED (supervisor retaining locks until confirmed or operator action)")
        if result.get("retained_stage_dirs"):
            lines.append(f"Retained:   {', '.join(str(p) for p in result['retained_stage_dirs'])}")
        if result.get("report_path"):
            lines.append(f"Report:     {result.get('report_path')}")
        if result.get("report_write_error"):
            lines.append(f"ReportErr:  {result.get('report_write_error')} (target={result.get('target_report_path')})")
    if result.get("error"):
        lines.append(f"Detail:     {result.get('error')}")
    return "\n".join(lines)
