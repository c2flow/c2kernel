"""SSH command and environment builder for direct `c2kernel` host connections.

Authentication mode is derived from whether `password` is present:
- key/alias host (no `password`): direct connection reading `~/.ssh/config` for
  alias `HostName`, `User`, `Port`, and `IdentityFile` while forcing
  `BatchMode=yes`, `ProxyJump=none`, `ControlMaster=no`, `ControlPath=none`,
  `ControlPersist=no`, `ClearAllForwardings=yes`, `ForwardAgent=no`,
  `ForwardX11=no`, and `PermitLocalCommand=no`.
- password host (`password` present): hermetic `-F /dev/null` (no `~/.ssh/config`
  inheritance or `SendEnv`), `BatchMode=no`, `ProxyJump=none`,
  `PubkeyAuthentication=no`,
  `PreferredAuthentications=password,keyboard-interactive`,
  `NumberOfPasswordPrompts=1`, and child env `SSH_ASKPASS` +
  `SSH_ASKPASS_REQUIRE=force` + `C2KERNEL_SSH_PASSWORD`.

All connections enforce `ServerAliveInterval=30` and `ServerAliveCountMax=6` to
send encrypted keepalives during server silence and disconnect unresponsive peers.

Host keys are always isolated to `<lab-dir>/state/known_hosts` (exact 0700 state
dir and exact 0600 regular file, symlinks and special files rejected) so direct
SSH connections never write to `$HOME/.ssh/known_hosts`.
`StrictHostKeyChecking=accept-new` is trust-on-first-use; users who already have
a verified host key may pre-populate `<lab-dir>/state/known_hosts`.
"""

import errno
import os
import pathlib
import re
import stat
import subprocess
from typing import Any

from c2kernel import hosts

ASKPASS = pathlib.Path(__file__).resolve().parent / "askpass.sh"
PASSWORD_ENV = "C2KERNEL_SSH_PASSWORD"
DEFAULT_CONNECT_TIMEOUT = 10
SERVER_ALIVE_INTERVAL = 30
SERVER_ALIVE_COUNT_MAX = 6
MIN_ASKPASS_OPENSSH = (8, 4)


def _format_known_hosts_option(path):
    raw = str(path)
    if not raw or any(ch in '"$' or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(f"known_hosts path contains unsupported characters: {raw!r}")
    escaped = raw.replace("%", "%%")
    return f'UserKnownHostsFile="{escaped}"'


def _verify_exact_mode(st, path, *, expect_dir, exact_mode):
    if expect_dir and not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{path} must be a directory")
    if not expect_dir and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{path} must be a regular file")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise ValueError(f"{path} must be owned by the current user")
    mode = stat.S_IMODE(st.st_mode)
    if mode != exact_mode:
        raise ValueError(
            f"{path} has permissions {mode:03o}, expected {exact_mode:03o}: run chmod {exact_mode:03o} {path}"
        )


def ensure_known_hosts(lab_dir: str | pathlib.Path | None = None) -> pathlib.Path:
    """Create or verify `<lab-dir>/state` (0700) and `known_hosts` (0600) without touching `$HOME`."""
    lab = hosts.resolve_lab_dir(lab_dir)
    state_dir = lab / "state"
    path = state_dir / "known_hosts"
    _format_known_hosts_option(path)

    try:
        st_dir = os.lstat(state_dir)
    except FileNotFoundError:
        state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        state_dir.chmod(0o700)
        st_dir = os.lstat(state_dir)
    if stat.S_ISLNK(st_dir.st_mode):
        raise ValueError(f"state directory must not be a symlink: {state_dir}")
    _verify_exact_mode(st_dir, state_dir, expect_dir=True, exact_mode=0o700)

    flags = (
        os.O_CREAT
        | os.O_APPEND
        | os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.EMLINK):
            raise ValueError(f"known_hosts must not be a symlink: {path}") from None
        if error.errno == errno.ENXIO:
            raise ValueError(f"{path} must be a regular file") from None
        if error.errno == errno.EACCES:
            try:
                _verify_exact_mode(os.lstat(path), path, expect_dir=False, exact_mode=0o600)
            except OSError:
                pass
        raise ValueError(f"Cannot open known_hosts {path}: {error.strerror or error}") from None
    try:
        _verify_exact_mode(os.fstat(fd), path, expect_dir=False, exact_mode=0o600)
    finally:
        os.close(fd)
    return path


def destination(record: dict[str, Any]) -> str:
    user = record.get("user")
    return f"{user}@{record['address']}" if user else record["address"]


def ssh_options(
    record: dict[str, Any],
    *,
    known_hosts: str | pathlib.Path,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
) -> list[str]:
    if type(connect_timeout) is not int or connect_timeout <= 0:
        raise ValueError("connect_timeout must be a positive integer")
    kh_opt = _format_known_hosts_option(known_hosts)
    options = []
    if record.get("password"):
        options += ["-F", "/dev/null"]
    options += [
        "-o", kh_opt,
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UpdateHostKeys=no",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", f"ServerAliveInterval={SERVER_ALIVE_INTERVAL}",
        "-o", f"ServerAliveCountMax={SERVER_ALIVE_COUNT_MAX}",
        "-o", "ProxyJump=none",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "ControlPersist=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "PermitLocalCommand=no",
    ]
    if record.get("password"):
        options += [
            "-o", "BatchMode=no",
            "-o", "PubkeyAuthentication=no",
            "-o", "PasswordAuthentication=yes",
            "-o", "KbdInteractiveAuthentication=yes",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "NumberOfPasswordPrompts=1",
        ]
    else:
        options += ["-o", "BatchMode=yes"]
    if record.get("port"):
        options += ["-p", str(record["port"])]
    return options


def child_env(record: dict[str, Any], base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build subprocess env: inject askpass triad for password hosts, scrub otherwise."""
    env = dict(os.environ if base_env is None else base_env)
    for key in (PASSWORD_ENV, "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"):
        env.pop(key, None)
    if record.get("password"):
        if not ASKPASS.is_file() or not os.access(ASKPASS, os.X_OK):
            raise RuntimeError(f"SSH_ASKPASS helper is missing or not executable: {ASKPASS}")
        env["SSH_ASKPASS"] = str(ASKPASS)
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env[PASSWORD_ENV] = record["password"]
    return env


def ssh_exec_command(
    record: dict[str, Any],
    *remote_argv: str,
    known_hosts: str | pathlib.Path,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
    ssh_executable: str = "ssh",
) -> list[str]:
    return [
        ssh_executable,
        *ssh_options(record, known_hosts=known_hosts, connect_timeout=connect_timeout),
        "-T",
        "--",
        destination(record),
        *remote_argv,
    ]


def ssh_sftp_probe_command(
    record: dict[str, Any],
    *,
    known_hosts: str | pathlib.Path,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
    ssh_executable: str = "ssh",
) -> list[str]:
    return [
        ssh_executable,
        *ssh_options(record, known_hosts=known_hosts, connect_timeout=connect_timeout),
        "-T",
        "-s",
        "--",
        destination(record),
        "sftp",
    ]


def parse_openssh_version(text: str) -> tuple[int, int] | None:
    match = re.search(r"OpenSSH_(\d+)\.(\d+)", text)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)))


def check_local_openssh(
    min_version: tuple[int, int] = MIN_ASKPASS_OPENSSH,
    ssh_executable: str = "ssh",
) -> tuple[int, int]:
    try:
        proc = subprocess.run(
            [ssh_executable, "-V"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"Checking local SSH version timed out ({ssh_executable!r})") from error
    except OSError as error:
        raise RuntimeError(f"Cannot execute local SSH client {ssh_executable!r}: {error}") from error
    combined = (proc.stderr or "") + "\n" + (proc.stdout or "")
    version = parse_openssh_version(combined)
    if version is None:
        raise RuntimeError(f"Cannot parse local OpenSSH version: {combined.strip()!r}")
    if version < min_version:
        raise RuntimeError(
            f"Password authentication requires OpenSSH >= {min_version[0]}.{min_version[1]} (SSH_ASKPASS_REQUIRE=force); "
            f"found {version[0]}.{version[1]}"
        )
    return version


if __name__ == "__main__":
    kh = pathlib.Path("/tmp/c2kernel-demo/known_hosts")
    print(ssh_exec_command({"address": "gpu-box"}, "sh", "-s", known_hosts=kh))
    pw = {"address": "192.0.2.10", "port": 32222, "user": "root+vm-demo", "password": "x"}
    print(ssh_exec_command(pw, "sh", "-s", known_hosts=kh))
    print(ssh_sftp_probe_command(pw, known_hosts=kh))
