"""Per-lab host inventory loader and validator for `<lab-dir>/hosts.toml`.

Passwords live only in `<lab-dir>/hosts.toml` (regular file owned by the current
user with no group/other permissions, e.g. 0600 or 0400; symlinks and special
files rejected via non-blocking `O_NOFOLLOW` + `fstat`) and child process
environments created by `c2kernel.transport`. This module never echoes passwords
or mistyped field/section names in errors or redacted output.
"""

import errno
import json
import os
import pathlib
import posixpath
import re
import stat
import tomllib
from typing import Any

LAB_DIR_ENV = "C2KERNEL_LAB_DIR"
C2KERNEL_HOSTS_ENV = "C2KERNEL_HOSTS"
ALLOWED_FIELDS = frozenset({"address", "port", "user", "password", "devices", "profile", "work_root"})
PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FORBIDDEN_PATH_CHARS = frozenset("'\"$`\\;|&<>?*[]{}!~#")


def resolve_lab_dir(lab_dir: str | pathlib.Path | None = None) -> pathlib.Path:
    """Resolve `<lab-dir>` while rejecting a symlink at the lab path itself."""
    if lab_dir is not None:
        raw = str(lab_dir).strip()
        if not raw:
            raise ValueError("lab_dir must not be empty")
        candidate = pathlib.Path(raw).expanduser()
    else:
        env_dir = os.environ.get(LAB_DIR_ENV, "").strip()
        candidate = pathlib.Path(env_dir).expanduser() if env_dir else pathlib.Path.cwd() / ".c2kernel"
    if not candidate.is_absolute():
        candidate = pathlib.Path.cwd() / candidate
    # Check the final lab path component BEFORE resolving symlinks so a symlinked lab dir is caught.
    try:
        st = os.lstat(candidate)
    except FileNotFoundError:
        st = None
    if st is not None and stat.S_ISLNK(st.st_mode):
        raise ValueError(f"lab directory must not be a symlink: {candidate}")
    if candidate.name in ("", ".", ".."):
        return candidate.resolve()
    return candidate.parent.resolve() / candidate.name


def hosts_path(lab_dir: str | pathlib.Path | None = None) -> pathlib.Path:
    return resolve_lab_dir(lab_dir) / "hosts.toml"


def known_hosts_path(lab_dir: str | pathlib.Path | None = None) -> pathlib.Path:
    return resolve_lab_dir(lab_dir) / "state" / "known_hosts"


def setup_reports_dir(lab_dir: str | pathlib.Path | None = None) -> pathlib.Path:
    return resolve_lab_dir(lab_dir) / "state" / "host-setup"


def wheels_mirror_dir(lab_dir: str | pathlib.Path | None = None) -> pathlib.Path:
    return resolve_lab_dir(lab_dir) / "cache" / "wheels-mirror"


def validate_profile_name(value: Any, source: str) -> str:
    if not isinstance(value, str) or not PROFILE_NAME_RE.fullmatch(value):
        raise ValueError(
            f"{source} profile must be a valid identifier (matching {PROFILE_NAME_RE.pattern})"
        )
    return value


def validate_posix_abs_path(value: Any, field: str, source: str) -> str:
    if not isinstance(value, str) or not value or not value.startswith("/"):
        raise ValueError(f"{source} {field} must be an absolute POSIX path starting with '/'")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in _FORBIDDEN_PATH_CHARS for ch in value):
        raise ValueError(f"{source} {field} must not contain whitespace, control characters, or shell metacharacters")
    raw_segments = value.split("/")
    if ".." in raw_segments:
        raise ValueError(f"{source} {field} must not contain '..' path segments")
    normalized = posixpath.normpath(value)
    if normalized == "/" or not normalized.startswith("/"):
        raise ValueError(f"{source} {field} must not be the root directory '/'")
    return normalized


def _is_plain_token(value):
    return (
        isinstance(value, str)
        and bool(value)
        and not value.startswith("-")
        and not any(
            ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in "@/\\"
            for ch in value
        )
    )


def normalize_devices(devices: Any, source: str) -> list[int]:
    if (
        not isinstance(devices, list)
        or not devices
        or any(type(item) is not int or item < 0 for item in devices)
    ):
        raise ValueError(f"{source} devices must be a non-empty list of non-negative integers")
    return sorted(set(devices))


def validate_record(name: str, record: Any) -> dict[str, Any]:
    if not _is_plain_token(name):
        raise ValueError(
            "hosts.toml contains an invalid host name (must be non-empty, contain no whitespace/control chars/@/path separators, and not start with '-')"
        )
    if not isinstance(record, dict):
        raise ValueError(f"[hosts.{name}] in hosts.toml must be a table")
    unknown = set(record) - ALLOWED_FIELDS
    if unknown:
        raise ValueError(
            f"[hosts.{name}] has {len(unknown)} unknown field(s) (allowed: {sorted(ALLOWED_FIELDS)})"
        )
    if "address" not in record or not _is_plain_token(record["address"]):
        raise ValueError(
            f"[hosts.{name}] requires a valid address (non-empty, no whitespace/control chars/@/path separators, and not starting with '-')"
        )
    validated = {"address": record["address"]}
    if "port" in record:
        port = record["port"]
        if type(port) is not int or not (1 <= port <= 65535):
            raise ValueError(f"[hosts.{name}] port must be an integer in 1..65535")
        validated["port"] = port
    if "user" in record:
        if not _is_plain_token(record["user"]):
            raise ValueError(
                f"[hosts.{name}] user must be non-empty, contain no whitespace/control chars/@/path separators, and not start with '-'"
            )
        validated["user"] = record["user"]
    if "password" in record:
        password = record["password"]
        if (
            not isinstance(password, str)
            or not password
            or any(ch in "\r\n\x00" for ch in password)
        ):
            raise ValueError(
                f"[hosts.{name}] password must be a non-empty string without newlines or NUL bytes (omit this field for key auth)"
            )
        validated["password"] = password
    if "devices" in record:
        validated["devices"] = normalize_devices(record["devices"], f"[hosts.{name}]")
    if "profile" in record:
        validated["profile"] = validate_profile_name(record["profile"], f"[hosts.{name}]")
    if "work_root" in record:
        validated["work_root"] = validate_posix_abs_path(record["work_root"], "work_root", f"[hosts.{name}]")
    return validated


def _read_protected_text(path):
    """Non-blocking `O_NOFOLLOW` open + `fstat` on the same fd to reject symlinks, FIFOs, and wide modes."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.EMLINK):
            raise ValueError(f"{path} must not be a symlink") from None
        if error.errno == errno.ENXIO:
            raise ValueError(f"{path} must be a regular file") from None
        raise ValueError(f"Cannot read {path}: {error.strerror or error}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} must be a regular file")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise ValueError(f"{path} must be owned by the current user")
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise ValueError(
                f"{path} permissions {mode:03o} allow group/others access: credential files must be owner-only (e.g. chmod 600 {path})"
            )
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = None
            return handle.read()
    finally:
        if fd is not None:
            os.close(fd)


def _format_toml_error_location(error):
    match = re.search(r"at line \d+, column \d+|at end of document", str(error))
    return match.group(0) if match else "invalid syntax"


def load_hosts(lab_dir: str | pathlib.Path | None = None) -> dict[str, dict[str, Any]]:
    """Load and validate all `[hosts.<name>]` entries from `<lab-dir>/hosts.toml`."""
    path = hosts_path(lab_dir)
    raw = _read_protected_text(path)
    try:
        data = tomllib.loads(raw) if raw is not None else {}
    except tomllib.TOMLDecodeError as error:
        loc = _format_toml_error_location(error)
        raise ValueError(f"TOML syntax error in {path} ({loc})") from None
    stray = set(data) - {"hosts"}
    if stray:
        raise ValueError(
            f"{path} only allows [hosts.<name>] tables; found {len(stray)} invalid top-level key(s)"
        )
    entries = data.get("hosts", {})
    if not isinstance(entries, dict):
        raise ValueError(f"{path} must define hosts under [hosts.<name>] tables")
    base = {name: validate_record(name, record) for name, record in entries.items()}
    if C2KERNEL_HOSTS_ENV not in os.environ:
        return base
    try:
        selected = json.loads(os.environ[C2KERNEL_HOSTS_ENV])
    except ValueError:
        raise ValueError(f"{C2KERNEL_HOSTS_ENV} must be a non-empty JSON object") from None
    if not isinstance(selected, dict) or not selected:
        raise ValueError(f"{C2KERNEL_HOSTS_ENV} must be a non-empty JSON object")
    active = {}
    for name, overrides in selected.items():
        if name not in base or not isinstance(overrides, dict) or overrides.keys() - {"devices"}:
            raise ValueError(f"{C2KERNEL_HOSTS_ENV} selects configured hosts and only overrides devices")
        active[name] = validate_record(name, {**base[name], **overrides})
    return active


def host_record(name: str, lab_dir: str | pathlib.Path | None = None) -> dict[str, Any]:
    """Return one validated host record or raise `ValueError` with setup guidance."""
    path = hosts_path(lab_dir)
    loaded = load_hosts(lab_dir)
    if name not in loaded:
        try:
            os.lstat(path)
        except FileNotFoundError:
            raise ValueError(
                f"Host inventory not found: {path} (create a 0600 owner-only file, "
                f"or pass --lab / set {LAB_DIR_ENV})"
            ) from None
        available = sorted(loaded)
        raise ValueError(
            f"Host is not active: {name} (active hosts: {available}; check {path} and {C2KERNEL_HOSTS_ENV})"
        )
    return loaded[name]


def redact_record(record: dict[str, Any]) -> dict[str, Any]:
    """Return a display-safe copy of a host record without its password."""
    shown = {k: v for k, v in record.items() if k != "password"}
    shown["auth"] = "password" if record.get("password") else "key"
    return shown


if __name__ == "__main__":
    for _name, _record in sorted(load_hosts().items()):
        print(_name, redact_record(_record))
