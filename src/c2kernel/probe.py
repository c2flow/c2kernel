"""Orchestrate remote SSH + full SFTP VERSION handshake probes, redaction, and summaries."""

import json
import os
import pathlib
import select
import struct
import subprocess
import time
from typing import Any

from c2kernel import hosts, transport

DEFAULT_PROBE_TIMEOUT = 30
DEFAULT_SFTP_TIMEOUT = 10
REMOTE_PROBE_FILE = pathlib.Path(__file__).resolve().with_name("remote_probe.py")
HEREDOC_SENTINEL = "__C2KERNEL_REMOTE_PROBE_PY__"
SFTP_INIT_PACKET = struct.pack(">IBI", 5, 1, 3)
SFTP_FXP_VERSION = 2
MAX_SFTP_VERSION_PAYLOAD = 65532


class _BoundedSecretScrubber:
    """Chunk-invariant UTF-8 byte scrubber keeping only unconsumed raw tail bytes (retained <= max_bytes + overlap)."""

    def __init__(self, secret: str | None, max_bytes: int = 2048):
        self._secret = secret.encode("utf-8") if secret else b""
        self._max_bytes = max_bytes
        self._overlap = max(len(self._secret) - 1, 0)
        self._pending = b""
        self._kept = bytearray()

    def _append(self, data):
        if not data or len(self._kept) >= self._max_bytes:
            return
        self._kept.extend(data[: self._max_bytes - len(self._kept)])

    def feed_bytes(self, data: bytes) -> None:
        if not data:
            return
        if not self._secret:
            self._append(data)
            return
        buf = self._pending + data
        secret = self._secret
        slen = len(secret)
        pos = 0
        while True:
            idx = buf.find(secret, pos)
            if idx == -1:
                break
            self._append(buf[pos:idx])
            self._append(b"***")
            pos = idx + slen
        # Keep only unconsumed raw input bytes so emitted "***" never re-matches later input.
        tail = buf[pos:]
        if self._overlap == 0:
            self._append(tail)
            self._pending = b""
        elif len(tail) > self._overlap:
            self._append(tail[: -self._overlap])
            self._pending = tail[-self._overlap :]
        else:
            self._pending = tail

    def finish(self) -> str:
        if self._pending:
            self._append(self._pending)
            self._pending = b""
        return bytes(self._kept).decode("utf-8", errors="replace")


def build_remote_shell_script() -> str:
    body = REMOTE_PROBE_FILE.read_text(encoding="utf-8")
    if HEREDOC_SENTINEL in body:
        raise RuntimeError(f"remote_probe.py must not contain delimiter {HEREDOC_SENTINEL}")
    return (
        "set -eu\n"
        'PATH="$PATH:/usr/local/bin:/usr/bin:/bin"\n'
        "if command -v python3 >/dev/null 2>&1 && "
        "python3 -B -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then\n"
        f"  exec python3 -B - <<'{HEREDOC_SENTINEL}'\n"
        f"{body.rstrip()}\n"
        f"{HEREDOC_SENTINEL}\n"
        "else\n"
        '  h="$(hostname 2>/dev/null | tr -d \'"\\\\\' || echo unknown)"\n'
        '  s="$(uname -s 2>/dev/null | tr -d \'"\\\\\' || echo unknown)"\n'
        '  r="$(uname -r 2>/dev/null | tr -d \'"\\\\\' || echo unknown)"\n'
        '  m="$(uname -m 2>/dev/null | tr -d \'"\\\\\' || echo unknown)"\n'
        '  printf \'{"hostname":"%s","uname":{"sysname":"%s","release":"%s","machine":"%s"},"python3":null}\\n\' "$h" "$s" "$r" "$m"\n'
        "fi\n"
    )


def redact_text(text: str, secret: str | None) -> str:
    if not secret:
        return text
    return text.replace(secret, "***")


def redact_string_values(value: Any, secret: str | None) -> Any:
    """Recursively scrub `secret` in string values only, preserving all dict keys and non-str types."""
    if not secret:
        return value
    if isinstance(value, str):
        return value.replace(secret, "***")
    if isinstance(value, list):
        return [redact_string_values(item, secret) for item in value]
    if isinstance(value, dict):
        return {k: redact_string_values(v, secret) for k, v in value.items()}
    return value


def _validate_sftp_version_frame(
    stdout_buf,
    target_len,
    *,
    returncode,
    timed_out,
    timeout,
    frame_error,
    err_text,
):
    if timed_out:
        return {"status": "failed", "protocol_version": None, "error": f"timeout (>{timeout}s)"}
    if frame_error:
        return {"status": "failed", "protocol_version": None, "error": frame_error}
    if target_len is None or len(stdout_buf) < target_len:
        expected_note = f"/{target_len}" if target_len is not None else ""
        return {
            "status": "failed",
            "protocol_version": None,
            "error": err_text or f"incomplete SFTP VERSION frame ({len(stdout_buf)}{expected_note} bytes, exit {returncode})",
        }
    pkt_len, pkt_type, proto_ver = struct.unpack(">IBI", bytes(stdout_buf[:9]))
    if pkt_type != SFTP_FXP_VERSION or pkt_len < 5:
        return {
            "status": "failed",
            "protocol_version": None,
            "error": f"unexpected SFTP packet type={pkt_type} len={pkt_len}",
        }
    return {"status": "ok", "protocol_version": proto_ver, "error": None}


def run_sftp_handshake(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = DEFAULT_SFTP_TIMEOUT,
    secret: str | None = None,
) -> dict[str, Any]:
    """Send SFTP INIT and read the complete declared VERSION frame under one deadline."""
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    except OSError as error:
        return {"status": "failed", "protocol_version": None, "error": redact_text(str(error), secret)}

    stdout_buf = bytearray()
    stderr_scrubber = _BoundedSecretScrubber(secret, max_bytes=2048)
    deadline = time.monotonic() + timeout
    timed_out = False
    target_len = None
    frame_error = None

    try:
        try:
            proc.stdin.write(SFTP_INIT_PACKET)
            proc.stdin.flush()
        except BrokenPipeError:
            pass

        out_fd = proc.stdout.fileno()
        err_fd = proc.stderr.fileno()
        open_fds = [out_fd, err_fd]

        while open_fds:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            ready, _, _ = select.select(open_fds, [], [], min(remaining, 0.25))
            if not ready:
                if out_fd not in open_fds and proc.poll() is not None:
                    break
                continue
            for fd in ready:
                if fd == out_fd:
                    want = 4 - len(stdout_buf) if target_len is None else target_len - len(stdout_buf)
                    chunk = os.read(out_fd, max(1, min(want, 4096)))
                    if not chunk:
                        open_fds.remove(out_fd)
                    else:
                        stdout_buf.extend(chunk)
                        if target_len is None and len(stdout_buf) >= 4:
                            (pkt_len,) = struct.unpack(">I", bytes(stdout_buf[:4]))
                            if pkt_len < 5 or pkt_len > MAX_SFTP_VERSION_PAYLOAD:
                                frame_error = f"invalid SFTP frame length={pkt_len}"
                                open_fds.remove(out_fd)
                            else:
                                target_len = 4 + pkt_len
                        if target_len is not None and len(stdout_buf) >= target_len:
                            open_fds.remove(out_fd)
                else:
                    chunk = os.read(err_fd, 4096)
                    if not chunk:
                        open_fds.remove(err_fd)
                    else:
                        stderr_scrubber.feed_bytes(chunk)
            if out_fd not in open_fds and not proc.stdin.closed:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        if not timed_out:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
            else:
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    timed_out = True
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    return _validate_sftp_version_frame(
        stdout_buf,
        target_len,
        returncode=proc.returncode,
        timed_out=timed_out,
        timeout=timeout,
        frame_error=frame_error,
        err_text=stderr_scrubber.finish().strip(),
    )


def _classify_remote_tool(tools, name, *, check_exit=True):
    if not isinstance(tools, dict) or name not in tools:
        return "unchecked"
    entry = tools.get(name)
    if entry is None:
        return "missing"
    if not isinstance(entry, dict):
        return "failed"
    if entry.get("skipped") == "budget_exceeded":
        return "unchecked"
    if check_exit:
        ok = entry.get("ok")
        if ok is None:
            return "unchecked"
        return "ok" if ok else "failed"
    return "found" if entry.get("path") else "missing"


def probe_host(
    name: str,
    *,
    lab_dir: str | pathlib.Path | None = None,
    timeout: int = DEFAULT_PROBE_TIMEOUT,
    sftp_timeout: int = DEFAULT_SFTP_TIMEOUT,
    ssh_executable: str = "ssh",
) -> dict[str, Any]:
    """Run a non-mutating SSH + SFTP VERSION handshake probe against one configured host."""
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("timeout must be a positive integer")
    if type(sftp_timeout) is not int or sftp_timeout <= 0:
        raise ValueError("sftp_timeout must be a positive integer")
    record = hosts.host_record(name, lab_dir=lab_dir)
    secret = record.get("password")
    if secret:
        transport.check_local_openssh(ssh_executable=ssh_executable)
    kh = transport.ensure_known_hosts(lab_dir=lab_dir)
    env = transport.child_env(record)
    connect_timeout = min(timeout, transport.DEFAULT_CONNECT_TIMEOUT)

    cmd = transport.ssh_exec_command(
        record,
        "sh",
        "-s",
        known_hosts=kh,
        connect_timeout=connect_timeout,
        ssh_executable=ssh_executable,
    )
    try:
        proc = subprocess.run(
            cmd,
            input=build_remote_shell_script(),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"Probing host {name!r} timed out (>{timeout}s)") from error
    except OSError as error:
        raise RuntimeError(f"Cannot start SSH client {ssh_executable!r}: {error}") from error

    if proc.returncode != 0:
        detail = redact_text((proc.stderr or proc.stdout or "").strip(), secret)[:500]
        raise RuntimeError(
            f"Probing host {name!r} failed (exit {proc.returncode}): {detail or 'no error output'}"
        )

    raw_stdout = (proc.stdout or "").strip()
    try:
        remote = json.loads(raw_stdout)
    except json.JSONDecodeError as error:
        safe_snippet = redact_text(raw_stdout, secret)[:300]
        raise RuntimeError(
            f"Host {name!r} returned non-JSON output: {safe_snippet!r}"
        ) from error
    if not isinstance(remote, dict):
        raise RuntimeError(f"Host {name!r} returned non-object JSON ({type(remote).__name__})")

    sftp_cmd = transport.ssh_sftp_probe_command(
        record,
        known_hosts=kh,
        connect_timeout=min(sftp_timeout, transport.DEFAULT_CONNECT_TIMEOUT),
        ssh_executable=ssh_executable,
    )
    sftp = run_sftp_handshake(sftp_cmd, env=env, timeout=sftp_timeout, secret=secret)

    # Derive program-generated tool statuses before redacting remote string values.
    # `sftp["error"]` was already scrubbed once inside `run_sftp_handshake`.
    tools = remote.get("tools")
    remote_rsync = _classify_remote_tool(tools, "rsync", check_exit=True)
    remote_scp = _classify_remote_tool(tools, "scp", check_exit=False)

    return {
        "host": name,
        "config": hosts.redact_record(record),
        "known_hosts": str(kh),
        "transfer": {
            "sftp_handshake": sftp["status"],
            "sftp_protocol_version": sftp["protocol_version"],
            "sftp_error": sftp["error"],
            "remote_rsync": remote_rsync,
            "remote_scp": remote_scp,
        },
        "remote": redact_string_values(remote, secret),
    }


def format_probe_summary(report: dict[str, Any]) -> str:
    remote = report.get("remote") if isinstance(report.get("remote"), dict) else {}
    cfg = report.get("config") if isinstance(report.get("config"), dict) else {}
    transfer = report.get("transfer") if isinstance(report.get("transfer"), dict) else {}
    os_rel = remote.get("os_release") if isinstance(remote.get("os_release"), dict) else {}
    uname = remote.get("uname") if isinstance(remote.get("uname"), dict) else {}
    endpoint = f"{cfg['user']}@" if cfg.get("user") else ""
    endpoint += str(cfg.get("address", ""))
    if cfg.get("port"):
        endpoint += f":{cfg['port']}"
    lines = [
        f"Host: {report.get('host')} ({endpoint}, auth={cfg.get('auth')})",
        f"Remote: hostname={remote.get('hostname')} user={remote.get('user')}",
        f"KnownHosts: {report.get('known_hosts')}",
        f"OS: {os_rel.get('pretty_name') or uname.get('sysname')} | Kernel: {uname.get('release')} | Arch: {uname.get('machine')} | Container: {remote.get('in_container')}",
        f"CPU/RAM: {remote.get('cpu_count')} cores / {remote.get('mem_total_gib')} GiB",
        (
            f"Transfer: sftp_handshake={transfer.get('sftp_handshake')}"
            f"(v{transfer.get('sftp_protocol_version')})"
            if transfer.get("sftp_protocol_version") is not None
            else f"Transfer: sftp_handshake={transfer.get('sftp_handshake')}"
        )
        + f" remote_rsync={transfer.get('remote_rsync')} remote_scp={transfer.get('remote_scp')}",
        f"Devices: {json.dumps(remote.get('devices') or {}, ensure_ascii=False)}",
    ]
    disks = remote.get("disks") if isinstance(remote.get("disks"), list) else []
    disk_text = ", ".join(
        f"{d.get('path')}={d.get('free_gib')}/{d.get('total_gib')}GiB"
        for d in disks
        if isinstance(d, dict) and d.get("path")
    )
    if disk_text:
        lines.append(f"Disks (free/total): {disk_text}")
    ascend = remote.get("ascend") if isinstance(remote.get("ascend"), dict) else None
    if ascend:
        lines.append(f"Ascend entries: {ascend.get('entries') or []}")
        lines.append(f"Ascend compilers: {json.dumps(ascend.get('compilers') or {}, ensure_ascii=False)}")
        if ascend.get("env_scripts"):
            lines.append(f"Ascend env scripts: {ascend['env_scripts']}")
        version_files = ascend.get("version_files")
        if isinstance(version_files, list) and version_files:
            vf_paths = sorted(item["path"] for item in version_files if isinstance(item, dict) and isinstance(item.get("path"), str))
            if vf_paths:
                lines.append(f"Ascend version files: {vf_paths}")
    accelerators = remote.get("accelerators") if isinstance(remote.get("accelerators"), dict) else {}
    for tool_name, result in accelerators.items():
        if isinstance(result, dict) and result.get("stdout"):
            lines.append(f"--- {tool_name} ---\n{result['stdout']}")
    envs = remote.get("python_envs") if isinstance(remote.get("python_envs"), list) else []
    for item in envs:
        if isinstance(item, dict):
            lines.append(
                f"Python: {item.get('executable')} ({item.get('version')}) packages={json.dumps(item.get('packages') or {}, ensure_ascii=False)}"
            )
    return "\n".join(lines)


if __name__ == "__main__":
    print("Remote shell script length:", len(build_remote_shell_script()), "chars")
