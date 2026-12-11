import fcntl
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import time
from types import SimpleNamespace

import pytest

from c2kernel import exec_runner, profiles, remote_exec as remote


@pytest.mark.parametrize("name", [".env", ".env.local", "dev.env", "hosts.toml", ".claude/settings.json",
                                  "cert.pem", "id_rsa.pub", "credentials.json", "link", "hard", "fifo"])
def test_reject_before_read(tmp_path, name):
    src = tmp_path / "src"
    path = src / name
    path.parent.mkdir(parents=True)
    data = tmp_path / "dummy"
    data.touch()
    if name == "fifo":
        os.mkfifo(path)
    elif name == "link":
        path.symlink_to(data)
    elif name == "hard":
        os.link(data, path)
    else:
        path.touch()
    with pytest.raises(ValueError):
        exec_runner.pack_candidate_dir(src)


def test_pack_ignores_build_residue_and_preserves_mode(tmp_path):
    for directory in ("build", ".git", "dist", "thing.egg-info"):
        (tmp_path / directory).mkdir()
        (tmp_path / directory / "old").touch()
    (tmp_path / "_compile.log").touch()
    script = tmp_path / "build.sh"
    script.write_text("true\n")
    script.chmod(0o700)
    data, names = exec_runner.pack_candidate_dir(tmp_path)
    assert names == ["build.sh"]
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        assert tar.getmember("build.sh").mode & 0o100
        assert tar.extractfile("build.sh").read() == b"true\n"


@pytest.fixture
def request_data(tmp_path):
    root = tmp_path
    for name in ("tmp", "locks", "envs/stack/venv/bin", "python/runtime"):
        (root / name).mkdir(mode=0o700, parents=True)
    for name in ("venv/bin/python", "activate-c2kernel.sh", "smoke.py"):
        (root / "envs/stack" / name).touch()
    (root / ".c2kernel-work-root.json").write_text(json.dumps(dict(
        managed_by="c2kernel", schema_version=remote.setup.WORK_ROOT_SCHEMA_VERSION, work_root=str(root))))
    state = dict(schema_version=remote.setup.STATE_SCHEMA_VERSION, stack_id="stack", stack_version="1",
                 status="ready", request_id="20261206T120000Z-01234567", updated_at="today",
                 recipe_sha256="a"*64, lock_sha256="b"*64, verified_devices=[1, 2],
                 verified_host_facts={"arch": "demo"}, python_runtime_dir=str(root / "python/runtime"),
                 uv_bin=str(root / "bin/uv"))
    (root / "envs/stack/state.json").write_text(json.dumps(state))
    return dict(request_id=state["request_id"], work_root=str(root), stack_id="stack", recipe_sha256=state["recipe_sha256"], device=1,
                timeout=10, preflight="", occupancy="""import json, sys
cfg = json.load(sys.stdin)
print(json.dumps(dict(preflight_ok=True, stable_host_facts={"arch": "demo"}, physical_to_logical={"1": 0, "2": 1}, processes=[])))
""", archives=[], collect_dir_relpath="out", env_overrides={}, prepare_argv=None,
                command_argv=[sys.executable, "-c", "print('ok')"], collect_argv=None)


@pytest.fixture
def local_probe(monkeypatch):
    # Exercise the full executor on the developer platform, substituting its Linux kernel interfaces.
    monkeypatch.setattr(remote, "enable_subreaper", lambda: None)
    monkeypatch.setattr(remote, "drain", lambda: None)
    monkeypatch.setattr(remote, "snapshot", lambda: {})
    monkeypatch.setattr(remote, "wait_command", lambda proc, deadline, disconnected, **kw: proc.wait(timeout=8))


def execute(req):
    return remote.execute(req, io.BytesIO(), io.BytesIO(), lambda: False)


@pytest.mark.parametrize("held,expected", [("env", "busy"), ("device-1", "busy"), ("device-2", "ok")])
def test_eval_shares_environment_but_excludes_target(request_data, local_probe, tmp_path, held, expected):
    lock = tmp_path / "locks" / held
    lock.touch(mode=0o600)
    with lock.open("rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        result = execute(request_data)
    assert result["status"] == expected, result
    assert not list((tmp_path / "tmp").iterdir())


@pytest.mark.parametrize("condition,expected", [("facts", "infra_error"), ("interpreter", "infra_error"),
                                                 ("occupied", "busy"), ("exec", "infra_error")])
def test_admission_and_exec_failure(request_data, local_probe, tmp_path, condition, expected):
    if condition == "facts":
        request_data["occupancy"] = request_data["occupancy"].replace("demo", "changed")
    elif condition == "interpreter":
        py = tmp_path / "envs/stack/venv/bin/python"
        py.unlink()
        py.symlink_to(sys.executable)
    elif condition == "occupied":
        request_data["occupancy"] = request_data["occupancy"].replace("processes=[]", "processes=[{}]")
    else:
        request_data["command_argv"] = [str(tmp_path / "absent")]
    result = execute(request_data)
    assert result["status"] == expected and result["command_returncode"] is None, result
    assert not list((tmp_path / "tmp").iterdir())


def test_tail_then_drain_then_collection_in_same_environment(request_data, local_probe, monkeypatch):
    monkeypatch.setenv("SSH_CLIENT", "1.2.3.4 1234 22")
    monkeypatch.setenv("SSH_CONNECTION", "1.2.3.4 1234 5.6.7.8 22")
    monkeypatch.setenv("BASH_ENV", "/nonexistent/bashrc")
    request_data["prepare_argv"] = [sys.executable, "-c", """import os,json
assert 'SSH_CLIENT' not in os.environ and 'SSH_CONNECTION' not in os.environ and 'BASH_ENV' not in os.environ
env = dict(os.environ, CHECK='resolved')
open('resolved-env.json','w').write(json.dumps(env))
"""]
    request_data["command_argv"] = [sys.executable, "-c", "import os; assert os.environ['CHECK']=='resolved'"]
    request_data["collect_argv"] = [sys.executable, "-c", "import os; assert os.environ['CHECK']=='resolved'"]
    events = []
    def wait(proc, *args, **kwargs):
        events.append(proc.args[-1] if proc.args[-1].endswith("occupancy.py") else proc.args[0])
        return proc.wait(timeout=5)
    monkeypatch.setattr(remote, "wait_command", wait)
    monkeypatch.setattr(remote, "snapshot", lambda: events.append("snapshot") or {})
    monkeypatch.setattr(remote, "drain", lambda: events.append("drain"))
    result = execute(request_data)
    assert result["status"] == "ok" and result["command_returncode"] == 0
    assert events[3] == events[5] == "snapshot"
    assert events[4].endswith("occupancy.py")
    assert events[6:8] == ["drain", sys.executable]


@pytest.mark.parametrize("inode,cpid,before,after,expected", [
    (0xEFFFFFFC, None, (10, False), (10, False), "contaminated"), (0xEFFFFFFC, None, (10, True), (10, True), "ok"),
    (0xEFFFFFFC, 17, (10, False), None, None), (0xEFFFFFFC, 17, (10, False), (11, False), None),
    (99, 17, (10, False), (10, False), "contaminated"), (99, 17, (10, True), (10, True), "ok"),
    (99, None, (10, False), (10, False), None)])
def test_tail_requires_stable_driver_identity(monkeypatch, inode, cpid, before, after, expected):
    monkeypatch.setattr(remote.os, "stat", lambda path: SimpleNamespace(st_ino=inode))
    args = ([{"pid": 17, "container_pid": cpid}], {17: before}, {17: after})
    if expected is None:
        with pytest.raises(ValueError):
            remote.tail_status(*args)
    else:
        assert remote.tail_status(*args) == expected


@pytest.mark.parametrize("invalid", [None, b"\xff"])
def test_optional_probe_only_blocks_execution(tmp_path, monkeypatch, invalid):
    path = tmp_path / "probe"
    if invalid:
        path.write_bytes(invalid)
    profile = SimpleNamespace(name="demo", stack_id="stack", occupancy_script_file=path)
    identity = SimpleNamespace(profile=profile, recipe_sha256="a"*64, preflight_script_text="")
    monkeypatch.setattr(profiles, "get_profile", lambda name: identity)
    monkeypatch.setattr(exec_runner.hosts, "host_record", lambda *a, **kw: {"profile": profile.name, "work_root": "/data"})
    with pytest.raises(ValueError, match="occupancy_script_file"):
        exec_runner.run_locked_remote("test", input_archives={}, command_argv=["true"])


def test_redaction_in_transferred_artifacts(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "stdout.log").write_text("mock-password")
    (out / "report.json").write_text('{"error":"mock-password","score":10}')
    archive = io.BytesIO()
    remote.pack(out, archive)
    response = tmp_path / "response"
    header = dict(status="ok", error="mock-password", archive_bytes=len(archive.getvalue()))
    response.write_bytes(json.dumps(header).encode() + b"\n" + archive.getvalue())
    result = exec_runner._exchange(["cat", str(response)], {}, {}, {}, 5, "mock-password")
    assert result["error"] == result["files"]["stdout.log"] == "***"
    assert json.loads(result["files"]["report.json"]) == {"error": "***", "score": 10}
    response.write_bytes(response.read_bytes()[:-1])
    with pytest.raises(ValueError, match="incomplete artifact transfer"):
        exec_runner._exchange(["cat", str(response)], {}, {}, {}, 5, None)


def test_bootstrap_over_local_pipes_returns_remote_admission_error(request_data, tmp_path):
    request_data["work_root"] = str(tmp_path / "missing")
    request_data["modules"] = {m.__name__.split(".")[-1]: Path(m.__file__).read_text()
                               for m in (remote.setup, remote)}
    result = exec_runner._exchange([sys.executable, "-B", "-I", "-c", exec_runner._BOOT],
                                   {}, request_data, {}, 5, None)
    assert result["status"] == "infra_error" and result["error"] == "unmanaged work root"
    assert result["files"] == {} and result["command_returncode"] is None


def _darwin_process_view(monkeypatch, pidfile):
    """Darwin adopts orphans into launchd. Supply Linux's adopted-parent and wait view for these two PIDs."""
    listdir, waitpid = os.listdir, os.waitpid
    def pids():
        return list(map(int, pidfile.read_text().split())) if pidfile.exists() else []
    def alive(pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True
    def wait(pid, flags):
        try:
            return waitpid(pid, flags)
        except ChildProcessError:
            if pid == -1 and any(alive(child) for child in pids()):
                return 0, 0
            raise
    def proc_stat(pid):
        parent, grandchild = pids()
        ppid = parent if pid == grandchild and alive(parent) else os.getpid()
        return "ok", ("S", ppid, 0, 0, 1)
    def wait_command(proc, deadline, disconnected, **kwargs):
        while proc.poll() is None:
            if disconnected() or time.monotonic() >= deadline:
                raise TimeoutError("client disconnected or remote execution timed out")
            time.sleep(0.01)
        return proc.returncode
    monkeypatch.setattr(remote, "enable_subreaper", lambda: None)
    monkeypatch.setattr(remote, "wait_command", wait_command)
    monkeypatch.setattr(remote.setup, "_read_proc_stat", proc_stat)
    monkeypatch.setattr(os, "listdir", lambda path: [str(p) for p in pids() if alive(p)] if path == "/proc" else listdir(path))
    monkeypatch.setattr(os, "waitpid", wait)


@pytest.mark.parametrize("disconnect", [False, True])
def test_session_escape_drained_before_unlock(request_data, tmp_path, disconnect):
    script = """import os,subprocess,sys,time
from pathlib import Path
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True)
Path(sys.argv[1]).write_text('%d %d' % (os.getpid(), child.pid))
time.sleep(30)
"""
    pidfile = tmp_path / "grandchild"
    request_data.update(command_argv=[sys.executable, "-c", script, str(pidfile)], timeout=2)
    code = """import io, json, runpy, sys
from pathlib import Path
from c2kernel import remote_exec
req, path, disconnect, test_module = json.load(sys.stdin)
if sys.platform == "darwin":
    import pytest
    runpy.run_path(test_module)["_darwin_process_view"](pytest.MonkeyPatch(), Path(path))
res = remote_exec.execute(req, io.BytesIO(), io.BytesIO(), lambda: disconnect and Path(path).is_file())
print(json.dumps(res))
"""
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=15,
                          input=json.dumps([request_data, str(pidfile), disconnect, __file__]), check=True)
    assert json.loads(proc.stdout)["status"] == "infra_error"
    for pid in map(int, pidfile.read_text().split()):
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    assert not list((tmp_path / "tmp").iterdir())
