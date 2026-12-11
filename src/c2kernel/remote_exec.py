"""Standalone, single-request Linux supervisor. All commands run inside one locked lifetime."""

import contextlib
import ctypes
import fcntl
import fnmatch
import json
import os
from pathlib import Path, PurePosixPath
import select
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

if __package__:
    from c2kernel import remote_setup as setup
else:
    import remote_setup as setup


def relative(name):
    path = PurePosixPath(name)
    if not path.parts or path.is_absolute() or ".." in path.parts or str(path) != name:
        raise ValueError("invalid archive path: %r" % name)
    return path


def reject_credential(path):
    name = path.name.lower()
    if (name in {".env", "hosts.toml", ".netrc"} or (name == "settings.json" and path.parent.name.lower() == ".claude")
            or any(fnmatch.fnmatchcase(name, pattern) for pattern in
                   (".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx",
                    "id_rsa*", "id_ed25519*", "credentials*"))):
        raise ValueError("credential path is not an artifact: %s" % path)


def regular_tree(root, select_entry=None):
    """Yield verified open files. Directory and file lookups stay relative to pinned descriptors."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def walk(fd, parent):
        for name in sorted(os.listdir(fd)):
            rel = parent / name
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            directory = stat.S_ISDIR(info.st_mode)
            if stat.S_ISLNK(info.st_mode) or not (directory or stat.S_ISREG(info.st_mode)):
                raise ValueError("expected plain file or directory: %s" % rel)
            if select_entry and not select_entry(rel, directory):
                continue
            reject_credential(rel)
            flags = dir_flags if directory else os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            child = os.open(name, flags, dir_fd=fd)
            try:
                if directory:
                    yield from walk(child, rel)
                else:
                    info = os.fstat(child)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("expected single-link regular file: %s" % rel)
                    with os.fdopen(child, "rb", closefd=False) as stream:
                        yield str(rel), info, stream
            finally:
                os.close(child)

    root_fd = os.open(root, dir_flags)
    try:
        yield from walk(root_fd, PurePosixPath())
    finally:
        os.close(root_fd)


def pack(root, output, select_entry=None):
    names = []
    with tarfile.open(fileobj=output, mode="w|gz") as archive:
        for name, info, stream in regular_tree(root, select_entry):
            item = tarfile.TarInfo(name)
            item.size = info.st_size
            item.mode = 0o700 if info.st_mode & 0o111 else 0o600
            archive.addfile(item, stream)
            names.append(name)
    return names


def unpack(archive_stream, root):
    root.mkdir(mode=0o700)
    with tarfile.open(fileobj=archive_stream, mode="r|gz") as archive:
        for item in archive:
            path = root / relative(item.name)
            if not item.isreg():
                raise ValueError("unexpected archive member: %s" % item.name)
            path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
            with path.open("xb") as output:
                shutil.copyfileobj(archive.extractfile(item), output)
            path.chmod(0o700 if item.mode & 0o111 else 0o600)


def enable_subreaper():
    status = Path("/proc/self/status").read_text().splitlines()
    ids = [line.split()[1:] for line in status if line.startswith("NStgid:")]
    if ids != [[str(os.getpid())]] or os.readlink("/proc/self") != str(os.getpid()):
        raise RuntimeError("procfs is not local to the supervisor PID namespace")
    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "cannot become child subreaper")


def drain():
    """Reap to ECHILD. Only signal our own unreaped direct children, including adopted orphans."""
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid:
            continue
        try:
            entries = os.listdir("/proc")
        except OSError:
            time.sleep(0.25)
            continue
        for name in entries:
            if name.isdecimal():
                status, record = setup._read_proc_stat(int(name))
                if status == "ok" and record[1] == os.getpid():
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(int(name), signal.SIGKILL)
        time.sleep(0.02)


def snapshot():
    records = {}
    for name in os.listdir("/proc"):
        if name.isdecimal():
            status, record = setup._read_proc_stat(int(name))
            if status == "ok":
                records[int(name)] = record
    result = {}
    for pid, (state, parent, _, _, started) in records.items():
        seen = {pid}
        while parent not in (0, os.getpid()) and parent in records and parent not in seen:
            seen.add(parent)
            parent = records[parent][1]
        if state != "Z" and parent in (0, os.getpid()):
            result[pid] = (started, parent == os.getpid())
    return result


def tail_status(rows, before, after):
    if not rows:
        return "ok"
    init_ns = os.stat("/proc/self/ns/pid").st_ino == 0xEFFFFFFC
    external = False
    for row in rows:
        pid = row["pid"] if init_ns else row.get("container_pid")
        if pid not in before or before[pid] != after.get(pid):
            raise ValueError("device process disappeared or changed identity")
        external |= not before[pid][1]
    return "contaminated" if external else "ok"


def wait_command(proc, deadline, disconnected, keep_zombie=False):
    while True:
        if disconnected() or time.monotonic() >= deadline:
            raise TimeoutError("client disconnected or remote execution timed out")
        exited = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
        if exited is not None and exited.si_pid == proc.pid:
            if keep_zombie:
                return exited.si_status if exited.si_code == os.CLD_EXITED else -exited.si_status
            return proc.wait()
        time.sleep(0.02)


@contextlib.contextmanager
def work_directory(root, request_id):
    setup._require_request_id(request_id)
    path = root / "tmp" / ("exec-" + request_id)
    path.mkdir(mode=0o700)
    try:
        yield str(path)
    finally:
        while os.path.lexists(path):
            try:
                shutil.rmtree(path)
            except PermissionError:
                for parent, children, _ in os.walk(path):
                    os.chmod(parent, 0o700)
                    for name in children:
                        child = Path(parent) / name
                        if not child.is_symlink():
                            child.chmod(0o700)
                time.sleep(0.25)
            except OSError:
                time.sleep(0.25)


def execute(req, payload, output, disconnected):
    root = Path(req["work_root"])
    stack_id = req["stack_id"]
    device = req["device"]
    deadline = time.monotonic() + req["timeout"]
    result = dict(status="infra_error", exec_phase="precheck", command_returncode=None,
                  physical_device=device, logical_device=None, host_facts={}, error=None)
    locks = setup._Supervisor(str(root))
    try:
        if setup._inspect_work_root_marker(str(root))[0] != "valid":
            raise ValueError("unmanaged work root")
        try:
            locks._open_and_lock(str(root / "locks/env"), fcntl.LOCK_SH | fcntl.LOCK_NB)
            if device is None:
                state_status, state = setup._inspect_stack_state(str(root), stack_id)
                if state_status == "present" and len(state.get("verified_devices", [])) == 1:
                    device, = state["verified_devices"]
                    result["physical_device"] = device
            if type(device) is not int or device < 0:
                raise ValueError("select one physical device")
            locks.acquire_device_locks([device])
        except BlockingIOError:
            return dict(result, status="busy")
        enable_subreaper()
        setup._assert_no_symlink_components(str(root), str(root / "tmp"))
        with work_directory(root, req["request_id"]) as dirname:
            work = Path(dirname)
            plugins = work / "probes"
            plugins.mkdir()
            for name in ("occupancy", "preflight"):
                script = plugins / (name + ".py")
                script.write_text(req[name], encoding="utf-8")
                script.chmod(0o400)
            config = dict(target_device=device, configured_devices=[device], work_root=str(root),
                          disk=setup._disk_stats_for_path(str(root)))
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("SSH_") and k not in ("BASH_ENV", "ENV", "PWD")}
            env.update(req["env_overrides"])
            env.update(C2KERNEL_WORK_ROOT=str(root), C2KERNEL_STACK_DIR=str(root / "envs" / stack_id),
                       C2KERNEL_TMP_DIR=dirname, C2KERNEL_RECIPE_SHA256=req["recipe_sha256"])

            def observe(tail):
                with tempfile.TemporaryFile() as response, tempfile.TemporaryFile() as errors:
                    proc = subprocess.Popen([sys.executable, "-B", str(plugins / "occupancy.py")],
                                            stdin=subprocess.PIPE, stdout=response, stderr=errors, cwd=plugins)
                    proc.stdin.write(json.dumps(dict(config, tail=tail)).encode())
                    proc.stdin.close()
                    if wait_command(proc, deadline, disconnected):
                        errors.seek(0)
                        raise ValueError(errors.read().decode(errors="replace"))
                    response.seek(0)
                    return json.load(response)

            try:
                report = observe(False)
                if report.get("preflight_ok") is not True:
                    raise ValueError(report.get("error") or "host preflight failed")
                facts = result["host_facts"] = report["stable_host_facts"]
                state_status, state = setup._inspect_stack_state(str(root), stack_id)
                if state_status != "present" or not setup._is_ready_match(
                    str(root), stack_id, state, req["recipe_sha256"], facts, [device]
                ):
                    raise ValueError("stack state or managed interpreter differs from verified setup")
                logical = result["logical_device"] = report["physical_to_logical"][str(device)]
                if report["processes"]:
                    return dict(result, status="busy")
                env["C2KERNEL_LOGICAL_DEVICE"] = str(logical)
                result["exec_phase"] = "setup_failed"
                for name, size in req["archives"]:
                    with tempfile.TemporaryFile() as archive:
                        while size:
                            chunk = payload.read(min(size, 1024 * 1024))
                            if not chunk:
                                raise EOFError("input archive interrupted")
                            archive.write(chunk)
                            size -= len(chunk)
                        archive.seek(0)
                        unpack(archive, work / relative(name))
                out = work / relative(req["collect_dir_relpath"])
                logs = out / "logs"
                logs.mkdir(parents=True)
                with (logs / "stdout.log").open("wb") as stdout, (logs / "stderr.log").open("wb") as stderr:
                    def launch(argv):
                        return subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                                stdout=stdout, stderr=stderr, start_new_session=True)

                    try:
                        if req["prepare_argv"]:
                            if wait_command(launch(req["prepare_argv"]), deadline, disconnected):
                                raise ValueError("command preparation failed")
                            env = json.loads((work / "resolved-env.json").read_text())
                        main = launch(req["command_argv"])
                        rc = wait_command(main, deadline, disconnected, keep_zombie=True)
                        result.update(exec_phase="command", command_returncode=rc)
                        before = snapshot()
                        rows = observe(True)["processes"]
                        result["status"] = tail_status(rows, before, snapshot())
                        main.wait()
                    except (OSError, ValueError, RuntimeError) as error:
                        result.update(status="infra_error", error=str(error))
                    finally:
                        drain()
                    if req["collect_argv"] and result["command_returncode"] is not None:
                        if wait_command(launch(req["collect_argv"]), deadline, disconnected):
                            result.update(status="infra_error", error="artifact collection failed")
                        drain()
                pack(out, output)
            finally:
                drain()
    except (OSError, ValueError, KeyError, EOFError, RuntimeError, tarfile.TarError) as error:
        result.update(status="infra_error", error=str(error))
    finally:
        locks.release_all_locks()
    return result


def serve(req):
    interrupted = []
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda signum, frame: interrupted.append(signum))
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    # The sender keeps stdin open until it receives the result. Only a hangup signals disconnect.
    watch = select.poll()
    watch.register(0, select.POLLHUP | select.POLLERR | getattr(select, "POLLRDHUP", 0))
    with tempfile.TemporaryFile() as output:
        result = execute(req, sys.stdin.buffer, output, lambda: bool(interrupted or watch.poll(0)))
        result["archive_bytes"] = output.tell()
        sys.stdout.buffer.write(json.dumps(result).encode() + b"\n")
        output.seek(0)
        shutil.copyfileobj(output, sys.stdout.buffer)
