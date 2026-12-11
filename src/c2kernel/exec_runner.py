"""Package a source directory and run commands through the host's locked executor."""

import io
import json
import os
import pathlib
import shlex
import subprocess
import tarfile
import tempfile
import threading

from c2kernel import hosts, probe, profiles, remote_exec, remote_setup, transport
from c2kernel.setup import generate_request_id


def _candidate_entry(path, directory):
    name = path.name.lower()
    if directory:
        return name not in {".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache",
                            ".ruff_cache", "build", "dist"} and not name.endswith(".egg-info")
    return name not in {".ds_store", "_compile.log"} and not name.endswith(".pyc")


def pack_candidate_dir(source_dir: pathlib.Path) -> tuple[bytes, list[str]]:
    output = io.BytesIO()
    names = remote_exec.pack(source_dir, output, _candidate_entry)
    return output.getvalue(), names


_BOOT = """import json, sys, types
request = json.loads(sys.stdin.buffer.readline())
for name, source in request.pop('modules').items():
    module = sys.modules[name] = types.ModuleType(name)
    exec(compile(source, name + '.py', 'exec'), module.__dict__)
sys.modules['remote_exec'].serve(request)
"""


def _exchange(command, env, request, archives, timeout, secret):
    """Stream the payload and leave the SSH input pipe open as the client's lifetime signal."""
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=output, stderr=errors, env=env) as ssh:
            def send():
                try:
                    ssh.stdin.write(json.dumps(request).encode() + b"\n")
                    for archive in archives.values():
                        ssh.stdin.write(archive)
                    ssh.stdin.flush()
                except (OSError, ValueError):
                    pass  # A busy or disconnected receiver may close before consuming the payload.

            writer = threading.Thread(target=send, daemon=True)
            writer.start()
            try:
                rc = ssh.wait(timeout)
            finally:
                if ssh.poll() is None:
                    ssh.kill()
                    ssh.wait()
                writer.join()
            errors.seek(0)
            if rc:
                raise RuntimeError(errors.read().decode(errors="replace") or f"SSH exited {rc}")
        output.seek(0)
        result = json.loads(output.readline())
        if not isinstance(result, dict) or result.get("status") not in {"ok", "busy", "infra_error", "contaminated"}:
            raise ValueError("invalid remote execution result")
        if result.pop("archive_bytes", None) != os.fstat(output.fileno()).st_size - output.tell():
            raise ValueError("incomplete artifact transfer")
        files = {}
        if output.read(1):
            output.seek(-1, 1)
            with tarfile.open(fileobj=output, mode="r|gz") as archive:
                for item in archive:
                    path = str(remote_exec.relative(item.name))
                    if not item.isreg() or path in files:
                        raise ValueError("invalid output archive")
                    data = archive.extractfile(item).read().decode("utf-8", errors="replace")
                    if path.endswith(".json") and secret:
                        try:
                            parsed = json.loads(data)
                        except ValueError:
                            data = probe.redact_text(data, secret)
                        else:
                            clean = probe.redact_string_values(parsed, secret)
                            if clean != parsed:
                                data = json.dumps(clean, ensure_ascii=False, indent=2) + "\n"
                    else:
                        data = probe.redact_text(data, secret)
                    files[path] = data
        result["error"] = probe.redact_text(result["error"], secret) if result.get("error") else None
        result["host_facts"] = probe.redact_string_values(result.get("host_facts", {}), secret)
        return dict(result, files=files)


def run_locked_remote(host_name, *, lab_dir=None, device=None, profile_override=None, input_archives,
                      prepare_argv=None, command_argv, collect_argv=None, env_overrides=None,
                      collect_dir_relpath="out", timeout=1800):
    record = hosts.host_record(host_name, lab_dir=lab_dir)
    secret = record.get("password")
    identity = profiles.get_profile(profile_override or record.get("profile"))
    configured = record.get("devices", [])
    if device is None and len(configured) == 1:
        device, = configured
    if configured and device not in configured:
        raise ValueError("choose one of the configured physical devices")
    if timeout <= 0 or not record.get("work_root"):
        raise ValueError("execution requires a work_root and positive timeout")
    request = dict(request_id=generate_request_id(), work_root=record["work_root"], stack_id=identity.profile.stack_id,
                   recipe_sha256=identity.recipe_sha256, device=device, timeout=timeout,
                   modules={mod.__name__.split(".")[-1]: pathlib.Path(mod.__file__).read_text()
                            for mod in (remote_setup, remote_exec)},
                   occupancy=profiles.load_occupancy_script(identity.profile),
                   preflight=identity.preflight_script_text, prepare_argv=prepare_argv,
                   command_argv=command_argv, collect_argv=collect_argv, env_overrides=env_overrides or {},
                   collect_dir_relpath=collect_dir_relpath,
                   archives=[(str(remote_exec.relative(k)), len(v)) for k, v in input_archives.items()])
    try:
        if secret:
            transport.check_local_openssh()
        command = transport.ssh_exec_command(record, "exec python3 -B -I -c " + shlex.quote(_BOOT),
                                             known_hosts=transport.ensure_known_hosts(lab_dir))
        result = _exchange(command, transport.child_env(record), request, input_archives, timeout, secret)
    except (OSError, EOFError, RuntimeError, ValueError, tarfile.TarError, subprocess.TimeoutExpired,
            KeyboardInterrupt) as error:
        result = dict(status="infra_error", exec_phase="precheck", command_returncode=None,
                      physical_device=device, host_facts={}, files={},
                      error=probe.redact_text(str(error) or "execution interrupted", secret))
    return dict(result, request_id=request["request_id"], stack_recipe_sha256=identity.recipe_sha256)
