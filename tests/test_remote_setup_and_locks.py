"""Tests for remote_setup supervisor, self-managed locks, subgroups, runtime publication, and offline sync."""

import base64
import errno
import fcntl
import hashlib
import io
import json
import os
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import zipfile

import pytest

from c2kernel import remote_setup


def _build_pure_python_wheel(
    dest_dir: pathlib.Path,
    dist_name: str,
    version: str,
    module_name: str,
    *,
    extra_files: dict[str, bytes] | None = None,
    requires: list[str] | None = None,
) -> dict:
    """Create a real valid PEP 427 pure-Python wheel on disk and return its install-plan entry."""
    norm_dist = dist_name.replace("-", "_")
    filename = f"{norm_dist}-{version}-py3-none-any.whl"
    whl_path = dest_dir / filename
    dist_info = f"{norm_dist}-{version}.dist-info"
    meta = f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: {version}\n"
    for req in requires or []:
        meta += f"Requires-Dist: {req}\n"
    wheel_meta = "Wheel-Version: 1.0\nGenerator: c2kernel-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    mod_code = f"VERSION = {version!r}\n"

    entries = {
        f"{dist_info}/METADATA": meta.encode("utf-8"),
        f"{dist_info}/WHEEL": wheel_meta.encode("utf-8"),
    }
    if extra_files is not None:
        entries.update(extra_files)
    else:
        entries[f"{module_name}.py"] = mod_code.encode("utf-8")
    record_lines = []
    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
            h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            record_lines.append(f"{name},sha256={h},{len(data)}\n")
        record_lines.append(f"{dist_info}/RECORD,,\n")
        zf.writestr(f"{dist_info}/RECORD", "".join(record_lines).encode("utf-8"))

    raw = whl_path.read_bytes()
    return {
        "name": dist_name,
        "version": version,
        "filename": filename,
        "url": f"https://example.invalid/{filename}",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size": len(raw),
        "_path": whl_path,
    }


_CACHED_BOOTSTRAP_BYTES: dict[str, tuple[bytes, dict]] = {}


def _build_fake_bootstrap_artifacts(tmp_path: pathlib.Path) -> tuple[dict, dict, pathlib.Path, pathlib.Path]:
    """Package real local `uv` and a genuine self-contained standalone CPython archive (cached once per run)."""
    if "uv" not in _CACHED_BOOTSTRAP_BYTES:
        uv_real = shutil.which("uv")
        assert uv_real is not None, "test requires local uv on PATH"
        uv_bin_bytes = pathlib.Path(uv_real).read_bytes()
        uv_bin_sha = hashlib.sha256(uv_bin_bytes).hexdigest()
        member = "uv-0.13.9.data/scripts/uv"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr(member, uv_bin_bytes)
        uv_whl_bytes = buf.getvalue()
        uv_meta = {
            "version": "0.13.9",
            "arch": "aarch64",
            "filename": "uv-0.13.9-test.whl",
            "url": "https://example.invalid/uv.whl",
            "size": len(uv_whl_bytes),
            "sha256": hashlib.sha256(uv_whl_bytes).hexdigest(),
            "binary_member": member,
            "binary_size": len(uv_bin_bytes),
            "binary_sha256": uv_bin_sha,
        }
        _CACHED_BOOTSTRAP_BYTES["uv"] = (uv_whl_bytes, uv_meta)

    if "py" not in _CACHED_BOOTSTRAP_BYTES:
        bp = pathlib.Path(sys.base_prefix).resolve()
        py_ver_dir = f"python{sys.version_info.major}.{sys.version_info.minor}"
        skip = {
            "test",
            "idlelib",
            "tkinter",
            "turtledemo",
            "pydoc_data",
            "ensurepip",
            "__pycache__",
            "site-packages",
            f"config-{sys.version_info.major}.{sys.version_info.minor}-darwin",
        }
        buf_tar = io.BytesIO()
        seen_names: set[str] = set()

        def _tar_filter(ti: tarfile.TarInfo) -> tarfile.TarInfo | None:
            parts = pathlib.PurePosixPath(ti.name).parts
            if any(p in skip for p in parts):
                return None
            if ti.issym() and os.path.isabs(ti.linkname):
                return None
            if ti.name in seen_names:
                return None
            seen_names.add(ti.name)
            return ti

        with tarfile.open(fileobj=buf_tar, mode="w:gz", compresslevel=1) as tf:
            candidates = [
                f"bin/{py_ver_dir}",
                "bin/python3",
                f"lib/{py_ver_dir}",
            ]
            for lib_entry in sorted((bp / "lib").glob("libpython*")):
                candidates.append(f"lib/{lib_entry.name}")
            for rel in candidates:
                src = bp / rel
                if src.exists() or src.is_symlink():
                    tf.add(src, arcname=f"python/{rel}", filter=_tar_filter)
        py_tar_bytes = buf_tar.getvalue()
        py_meta = {
            "python_build": "cpython-3.12.16+test",
            "arch": "aarch64",
            "filename": "cpython-3.12.16+test.tar.gz",
            "url": "https://example.invalid/cpython.tar.gz",
            "size": len(py_tar_bytes),
            "sha256": hashlib.sha256(py_tar_bytes).hexdigest(),
            "python_relpath": "python/bin/python3",
        }
        _CACHED_BOOTSTRAP_BYTES["py"] = (py_tar_bytes, py_meta)

    uv_bytes, uv_meta = _CACHED_BOOTSTRAP_BYTES["uv"]
    py_bytes, py_meta = _CACHED_BOOTSTRAP_BYTES["py"]
    uv_whl = tmp_path / uv_meta["filename"]
    py_tar = tmp_path / py_meta["filename"]
    uv_whl.write_bytes(uv_bytes)
    py_tar.write_bytes(py_bytes)
    return dict(uv_meta), dict(py_meta), uv_whl, py_tar


def _seed_remote_blob(work_root: pathlib.Path, src_path: pathlib.Path, sha256: str) -> None:
    dest_dir = work_root / "wheels" / "sha256"
    dest_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src_path, dest_dir / sha256)


def _ok_preflight_script(occupancy="idle", facts_extra="", devices="[3]"):
    return (
        "import json, os\n"
        "cfg = json.loads(os.environ.get('C2KERNEL_PREFLIGHT_CONFIG', '{}'))\n"
        f"devs = cfg.get('configured_devices') or {devices}\n"
        "print(json.dumps({\n"
        "  'preflight_ok': True,\n"
        "  'resolved_devices': sorted(devs),\n"
        f"  'occupancy': {occupancy!r},\n"
        "  'occupancy_detail': 'test',\n"
        f"  'stable_host_facts': {{'arch': 'aarch64', 'cann': '9.2.1'{facts_extra}}},\n"
        "}))\n"
    )


def _ok_smoke_script(import_module="demo_mod"):
    return (
        "import importlib, json, os, pathlib, sys\n"
        f"mod = importlib.import_module({import_module!r})\n"
        "venv = pathlib.Path(os.environ['C2KERNEL_STACK_DIR']).resolve() / 'venv'\n"
        "assert pathlib.Path(mod.__file__).resolve().is_relative_to(venv)\n"
        "assert os.environ.get('PYTHONDONTWRITEBYTECODE') == '1'\n"
        "assert os.environ['HOME'].startswith(os.environ['C2KERNEL_WORK_ROOT'])\n"
        "devs = sorted(int(x) for x in os.environ['C2KERNEL_TARGET_DEVICES'].split(',') if x)\n"
        "print(json.dumps({'ok': True, 'verified_devices': devs, 'mod_ver': mod.VERSION}))\n"
    )


def _make_apply_payload(
    work_root: pathlib.Path,
    uv_meta: dict,
    py_meta: dict,
    wheel_entry: dict,
    *,
    stack_id: str = "demo-stack",
    recipe_sha: str = "1" * 64,
    request_id: str = "20261204T120000Z-00000001",
    devices: list[int] | None = None,
    preflight_script: str | None = None,
    smoke_script: str | None = None,
    min_free_bytes: int = 1024,
) -> dict:
    clean_wheel = {k: v for k, v in wheel_entry.items() if not k.startswith("_")}
    return {
        "work_root": str(work_root),
        "stack_id": stack_id,
        "stack_version": "0.1.0",
        "recipe_sha256": recipe_sha,
        "lock_sha256": "2" * 64,
        "request_id": request_id,
        "devices": [3] if devices is None else devices,
        "timeout_sec": 120,
        "min_free_bytes": min_free_bytes,
        "uv_artifact": uv_meta,
        "python_artifact": py_meta,
        "wheels": [clean_wheel],
        "pyproject_text": '[project]\nname = "demo"\nversion = "0.1.0"\n',
        "lock_text": "version = 1\n",
        "install_plan_text": json.dumps({"schema_version": 1, "wheels": [clean_wheel]}),
        "activate_prelude_text": "export DEMO_PRELUDE=1\n",
        "preflight_script": preflight_script or _ok_preflight_script(),
        "smoke_script_text": smoke_script or _ok_smoke_script(),
    }


def test_offline_full_lifecycle_reused_drift_and_shared_python(tmp_path):
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl_v1 = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")

    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl_v1["_path"], whl_v1["sha256"])

    # 1. Cold offline install -> ok / ready
    p1 = _make_apply_payload(work_root, uv_meta, py_meta, whl_v1, request_id="20261204T120000Z-00000001")
    r1 = remote_setup._cmd_apply(p1)
    assert r1["status"] == "ok", r1
    assert r1["persisted_state_status"] == "ready"
    assert r1["state"]["verified_devices"] == [3]
    assert not (work_root / "tmp" / "20261204T120000Z-00000001").exists()

    # 2. Second run -> authoritative locked reused carrying BOTH caller request_id and observed_ready_request_id
    p2 = _make_apply_payload(work_root, uv_meta, py_meta, whl_v1, request_id="20261204T120000Z-00000002")
    r2 = remote_setup._cmd_apply(p2)
    assert r2["status"] == "reused"
    assert r2["request_id"] == "20261204T120000Z-00000002"
    assert r2["observed_ready_request_id"] == "20261204T120000Z-00000001"

    # 3. Host facts drift (same recipe_sha256, CANN upgraded) -> re-smoke without rebuilding venv!
    p3 = _make_apply_payload(
        work_root,
        uv_meta,
        py_meta,
        whl_v1,
        request_id="20261204T120000Z-00000003",
        preflight_script=_ok_preflight_script(facts_extra=", 'driver': '26.2.0'"),
    )
    r3 = remote_setup._cmd_apply(p3)
    assert r3["status"] == "ok"
    assert r3["reason"] == "reverified_after_drift"
    assert r3["state"]["request_id"] == "20261204T120000Z-00000003"
    assert r3["state"]["verified_host_facts"]["driver"] == "26.2.0"

    # 4. Pre-mutation refusal (device occupied) preserves ready state untouched!
    p4 = _make_apply_payload(
        work_root,
        uv_meta,
        py_meta,
        whl_v1,
        request_id="20261204T120000Z-00000004",
        preflight_script=_ok_preflight_script(occupancy="occupied"),
    )
    r4 = remote_setup._cmd_apply(p4)
    assert r4["status"] == "busy"
    assert r4["reason"] == "device_occupied"
    assert r4["persisted_state_status"] == "ready"
    state_now = json.loads((work_root / "envs" / "demo-stack" / "state.json").read_text())
    assert state_now["status"] == "ready"
    assert state_now["request_id"] == "20261204T120000Z-00000003"

    # 5. Second logical stack shares the exact published uv and standalone Python cleanly!
    p5 = _make_apply_payload(work_root, uv_meta, py_meta, whl_v1, stack_id="second-stack", request_id="20261204T120000Z-00000005")
    r5 = remote_setup._cmd_apply(p5)
    assert r5["status"] == "ok"
    assert r5["state"]["python_runtime_dir"] == r1["state"]["python_runtime_dir"]
    assert r5["state"]["uv_bin"] == r1["state"]["uv_bin"]


def test_two_aliases_shared_root_env_lock_blocks_setup_on_different_card(tmp_path):
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    locks_dir = work_root / "locks"
    locks_dir.mkdir(mode=0o700)
    env_lock = locks_dir / "env"
    dev3_lock = locks_dir / "device-3"
    env_lock.write_text("sentinel-env\n", encoding="utf-8")
    env_lock.chmod(0o600)
    dev3_lock.write_text("sentinel-dev3\n", encoding="utf-8")
    dev3_lock.chmod(0o600)
    env_inode_before = os.stat(env_lock).st_ino

    # Alias A simulates active `eval` holding locks/env (LOCK_SH) + device-3 (LOCK_EX) in another process.
    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import fcntl, sys, time; "
                "f1 = open(sys.argv[1], 'r+'); fcntl.flock(f1, fcntl.LOCK_SH); "
                "f2 = open(sys.argv[2], 'r+'); fcntl.flock(f2, fcntl.LOCK_EX); "
                "print('LOCKED', flush=True); time.sleep(30)"
            ),
            str(env_lock),
            str(dev3_lock),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "LOCKED"
        # Alias B runs setup targeting a DIFFERENT card (device-5) against the same work_root -> MUST get busy!
        p = _make_apply_payload(work_root, uv_meta, py_meta, whl, devices=[5], request_id="20261204T120000Z-0000000a")
        res = remote_setup._cmd_apply(p)
        assert res["status"] == "busy"
        assert res["reason"] == "lock_busy"
        # Lock file was neither truncated nor unlinked.
        assert os.stat(env_lock).st_ino == env_inode_before
        assert env_lock.read_text(encoding="utf-8") == "sentinel-env\n"
    finally:
        holder.kill()
        holder.wait()


def test_supervisor_drains_grandchild_and_same_session_setpgid_subgroup(tmp_path):
    """Direct child exits early while grandchildren hold stdout open and trap SIGTERM briefly:
    (a) a grandchild in the original PGID keeping stdout inherited, and
    (b) a second grandchild calling os.setpgid(0, 0) (new PGID inside the SAME session) ignoring SIGTERM.
    Supervisor MUST start draining immediately on direct-child exit (timed_out=False, fast),
    keep BOTH locks contended during the delayed drain, and kill/drain BOTH grandchildren before returning.
    """
    work_root = tmp_path / "work"
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    pid_file = tmp_path / "pids.json"
    probe_file = tmp_path / "lock_probe.json"

    launcher_code = f"""
import json, os, subprocess, sys, time
g1 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
g2 = subprocess.Popen(
    [
        sys.executable,
        "-c",
        "import os, signal, time; os.setpgid(0, 0); signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
    ],
)
time.sleep(0.25)
open({str(pid_file)!r}, "w").write(json.dumps({{"g1": g1.pid, "g2": g2.pid}}))
print("child-done", flush=True)
"""
    sup = remote_setup._Supervisor(str(work_root), drain_timeout_sec=10.0)
    sup.acquire_env_lock()
    sup.acquire_device_locks([3])

    # Competing process polls BOTH locks while g2 forces a >0.5s delayed drain (SIGTERM grace -> SIGKILL).
    lock_probe = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import fcntl, json, pathlib, sys, time; "
                "env_p, dev_p, out_p = sys.argv[1:4]; "
                "seen = {'env_busy': False, 'dev_busy': False}; "
                "deadline = time.monotonic() + 5.0\n"
                "while time.monotonic() < deadline:\n"
                "  for key, p in (('env_busy', env_p), ('dev_busy', dev_p)):\n"
                "    with open(p, 'r+') as f:\n"
                "      try:\n"
                "        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "        fcntl.flock(f, fcntl.LOCK_UN)\n"
                "      except BlockingIOError:\n"
                "        seen[key] = True\n"
                "  if seen['env_busy'] and seen['dev_busy']: break\n"
                "  time.sleep(0.05)\n"
                "pathlib.Path(out_p).write_text(json.dumps(seen))\n"
            ),
            str(work_root / "locks" / "env"),
            str(work_root / "locks" / "device-3"),
            str(probe_file),
        ]
    )
    t0 = time.monotonic()
    try:
        res = sup.run_supervised([sys.executable, "-c", launcher_code], env=dict(os.environ), cwd=str(tmp_path), timeout_sec=15.0)
        elapsed = time.monotonic() - t0
        assert res["returncode"] == 0
        assert res["timed_out"] is False
        assert res["interrupted"] is False
        assert not res["drain_unconfirmed"]
        assert "child-done" in res["stdout"]
        # Must NOT have waited for the 15s step timeout just because grandchildren held stdout open!
        assert elapsed < 6.0, f"draining took too long ({elapsed:.2f}s)"
    finally:
        sup.release_all_locks()
        lock_probe.wait(timeout=10)

    seen_locks = json.loads(probe_file.read_text(encoding="utf-8"))
    assert seen_locks == {"env_busy": True, "dev_busy": True}

    pids = json.loads(pid_file.read_text())
    for _label, pid in pids.items():
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_unconfirmed_drain_indeterminate_proc_holds_locks_and_blocks_publication(tmp_path):
    """When process scan visibility is indeterminate (unreadable/malformed /proc entry),
    the lock-owning supervisor MUST:
      1. fail the step (never publish `ready` or `failed`, never start next step),
      2. retain `tmp/<request_id>` on uncertainty,
      3. stay alive holding BOTH `locks/env` and `locks/device-3` even when stdout & stderr are closed!
    Tested BOTH pre-mutation (locked preflight) and post-mutation (during smoke after `building`).
    """
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    fake_proc = tmp_path / "fake_proc"
    fake_proc.mkdir(parents=True)
    bad_pid_dir = fake_proc / "88888"

    # Case 1: Pre-mutation indeterminate /proc during locked preflight -> zero mutation, holds BOTH locks!
    bad_pid_dir.mkdir(parents=True)
    (bad_pid_dir / "stat").write_text("88888 (corrupt-stat-preflight", encoding="utf-8")
    p_pre = _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000029")
    p_pre["drain_timeout_sec"] = 0.2
    p_pre["unconfirmed_poll_sec"] = 0.1
    proc_pre = subprocess.Popen(
        [sys.executable, remote_setup.__file__, "--mode", "apply", "--proc-root", str(fake_proc)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc_pre.stdin is not None and proc_pre.stdout is not None and proc_pre.stderr is not None
        proc_pre.stdin.write(json.dumps(p_pre))
        proc_pre.stdin.close()
        reply_pre = json.loads(proc_pre.stdout.readline())
        assert reply_pre["status"] == "failed" and reply_pre["reason"] == "drain_unconfirmed"
        assert reply_pre["drain_unconfirmed"] is True
        assert reply_pre["persisted_state_status"] is None
        proc_pre.stdout.close()
        proc_pre.stderr.close()
        time.sleep(0.25)
        assert proc_pre.poll() is None
        assert not (work_root / "envs" / "demo-stack" / "state.json").exists()
        for lock_name in ("env", "device-3"):
            with open(work_root / "locks" / lock_name, "r+") as handle:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        shutil.rmtree(bad_pid_dir)
        assert proc_pre.wait(timeout=5.0) != 0
    finally:
        if proc_pre.poll() is None:
            proc_pre.kill()
            proc_pre.wait()

    # Case 2: Post-mutation indeterminate /proc triggered during smoke (after `building` and `req_tmp_dir` exist),
    # with client closing BOTH stdout AND stderr BEFORE supervisor even attempts to flush JSON!
    smoke_poison_proc = (
        f"import json, os, pathlib\n"
        f"bad = pathlib.Path({str(bad_pid_dir)!r})\n"
        f"bad.mkdir(parents=True, exist_ok=True)\n"
        f"(bad / 'stat').write_text('88888 (corrupt-stat-post', encoding='utf-8')\n"
        f"print(json.dumps({{'ok': True, 'verified_devices': [3]}}))\n"
    )
    payload2 = _make_apply_payload(
        work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000028", smoke_script=smoke_poison_proc
    )
    payload2["drain_timeout_sec"] = 0.2
    payload2["unconfirmed_poll_sec"] = 0.1

    proc2 = subprocess.Popen(
        [sys.executable, remote_setup.__file__, "--mode", "apply", "--proc-root", str(fake_proc)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc2.stdin is not None and proc2.stdout is not None and proc2.stderr is not None
        proc2.stdin.write(json.dumps(payload2))
        proc2.stdin.close()
        # Close BOTH stdout & stderr immediately to trigger BrokenPipeError on stdout/stderr writes!
        proc2.stdout.close()
        proc2.stderr.close()

        # Wait until smoke poisoned fake_proc and supervisor entered lock hold.
        deadline_wait = time.monotonic() + 15.0
        while time.monotonic() < deadline_wait:
            if (bad_pid_dir / "stat").is_file():
                break
            time.sleep(0.05)
        assert (bad_pid_dir / "stat").is_file(), "smoke did not reach post-mutation phase"
        time.sleep(0.5)
        assert proc2.poll() is None, "supervisor crashed on BrokenPipeError instead of holding locks!"

        # BOTH kernel locks MUST remain contended, state MUST stay `building` (NOT `ready`/`failed`),
        # and req_tmp_dir MUST be retained!
        for lock_name in ("env", "device-3"):
            with open(work_root / "locks" / lock_name, "r+") as handle:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state_disk = json.loads((work_root / "envs" / "demo-stack" / "state.json").read_text(encoding="utf-8"))
        assert state_disk["status"] == "building"
        assert state_disk["request_id"] == "20261204T120000Z-00000028"
        assert (work_root / "tmp" / "20261204T120000Z-00000028").is_dir()

        # Once visibility clears, supervisor confirms drain, exits non-zero, and BOTH locks become acquirable!
        shutil.rmtree(bad_pid_dir)
        assert proc2.wait(timeout=5.0) != 0
        for lock_name in ("env", "device-3"):
            with open(work_root / "locks" / lock_name, "r+") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        if proc2.poll() is None:
            proc2.kill()
            proc2.wait()

    # Case 3 (Round-6 R2-4): Staged standalone Python interpreter sanity check hits indeterminate /proc ->
    # supervisor MUST retain the staged interpreter tree (NOT delete it while drain is unconfirmed!),
    # report its path in `retained_stage_dirs`, hold BOTH locks, leave `building` & `req_tmp_dir` on disk,
    # and clean up the retained stage dir ONLY once drain is confirmed (or preserve it on operator SIGTERM)!
    def _build_poison_python_tar(tar_path: pathlib.Path, bad_dir: pathlib.Path) -> dict:
        script_bytes = (
            f"#!{sys.executable}\n"
            "import json, pathlib\n"
            f"bad = pathlib.Path({str(bad_dir)!r})\n"
            "bad.mkdir(parents=True, exist_ok=True)\n"
            "(bad / 'stat').write_text('88888 (corrupt-stat-staged-py', encoding='utf-8')\n"
            "print(json.dumps({'version': [3, 12, 16], 'sqlite': '3.45.0'}))\n"
        ).encode("utf-8")
        with tarfile.open(tar_path, "w:gz") as tf:
            ti = tarfile.TarInfo("python/bin/python3")
            ti.size = len(script_bytes)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(script_bytes))
        raw = tar_path.read_bytes()
        return {
            "python_build": "cpython-3.12.16+poison",
            "arch": "aarch64",
            "filename": tar_path.name,
            "url": "https://example.invalid/" + tar_path.name,
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "python_relpath": "python/bin/python3",
        }

    # 3a. Confirmed drain cleans up retained staged Python directory and releases locks.
    work_py_a = tmp_path / "work_py_stage_drain"
    bad_py_a = tmp_path / "fake_proc_py_a" / "88888"
    bad_py_a.parent.mkdir(parents=True)
    poison_tar_a = tmp_path / "poison_py_a.tar.gz"
    poison_meta_a = _build_poison_python_tar(poison_tar_a, bad_py_a)
    remote_setup._adopt_work_root(str(work_py_a), "20261204T120000Z-00000040")
    _seed_remote_blob(work_py_a, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_py_a, poison_tar_a, poison_meta_a["sha256"])
    _seed_remote_blob(work_py_a, whl["_path"], whl["sha256"])

    p_py_a = _make_apply_payload(work_py_a, uv_meta, poison_meta_a, whl, request_id="20261204T120000Z-00000041")
    p_py_a["drain_timeout_sec"] = 0.2
    p_py_a["unconfirmed_poll_sec"] = 0.1
    proc_py_a = subprocess.Popen(
        [sys.executable, remote_setup.__file__, "--mode", "apply", "--proc-root", str(bad_py_a.parent)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc_py_a.stdin is not None and proc_py_a.stdout is not None and proc_py_a.stderr is not None
        proc_py_a.stdin.write(json.dumps(p_py_a))
        proc_py_a.stdin.close()
        reply_py_a = json.loads(proc_py_a.stdout.readline())
        assert reply_py_a["status"] == "failed" and reply_py_a["reason"] == "drain_unconfirmed", reply_py_a
        assert reply_py_a["drain_unconfirmed"] is True
        assert reply_py_a["persisted_state_status"] == "building"
        retained_a = reply_py_a.get("retained_stage_dirs") or []
        assert len(retained_a) == 1, f"expected retained staged Python path, got: {reply_py_a}"
        retained_stage_a = pathlib.Path(retained_a[0])
        assert retained_stage_a.is_dir(), f"staged Python dir was deleted before drain confirmed: {retained_stage_a}"
        assert (retained_stage_a / "python" / "bin" / "python3").is_file()
        assert (work_py_a / "tmp" / "20261204T120000Z-00000041").is_dir()
        assert json.loads((work_py_a / "envs" / "demo-stack" / "state.json").read_text(encoding="utf-8"))["status"] == "building"
        proc_py_a.stdout.close()
        proc_py_a.stderr.close()
        time.sleep(0.25)
        assert proc_py_a.poll() is None
        for lock_name in ("env", "device-3"):
            with open(work_py_a / "locks" / lock_name, "r+") as handle:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Clear /proc corruption -> supervisor confirms drain, cleans up retained stage, and releases locks!
        shutil.rmtree(bad_py_a)
        assert proc_py_a.wait(timeout=5.0) != 0
        assert not retained_stage_a.exists(), "retained staged Python dir should be removed after confirmed drain"
        for lock_name in ("env", "device-3"):
            with open(work_py_a / "locks" / lock_name, "r+") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        if proc_py_a.poll() is None:
            proc_py_a.kill()
            proc_py_a.wait()

    # 3b. Operator SIGTERM while drain is still unconfirmed preserves the retained staged Python dir for recovery!
    work_py_b = tmp_path / "work_py_stage_sigterm"
    bad_py_b = tmp_path / "fake_proc_py_b" / "88888"
    bad_py_b.parent.mkdir(parents=True)
    poison_tar_b = tmp_path / "poison_py_b.tar.gz"
    poison_meta_b = _build_poison_python_tar(poison_tar_b, bad_py_b)
    remote_setup._adopt_work_root(str(work_py_b), "20261204T120000Z-00000042")
    _seed_remote_blob(work_py_b, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_py_b, poison_tar_b, poison_meta_b["sha256"])
    _seed_remote_blob(work_py_b, whl["_path"], whl["sha256"])

    p_py_b = _make_apply_payload(work_py_b, uv_meta, poison_meta_b, whl, request_id="20261204T120000Z-00000043")
    p_py_b["drain_timeout_sec"] = 0.2
    p_py_b["unconfirmed_poll_sec"] = 0.1
    proc_py_b = subprocess.Popen(
        [sys.executable, remote_setup.__file__, "--mode", "apply", "--proc-root", str(bad_py_b.parent)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc_py_b.stdin is not None and proc_py_b.stdout is not None and proc_py_b.stderr is not None
        proc_py_b.stdin.write(json.dumps(p_py_b))
        proc_py_b.stdin.close()
        reply_py_b = json.loads(proc_py_b.stdout.readline())
        retained_b = reply_py_b.get("retained_stage_dirs") or []
        assert len(retained_b) == 1
        retained_stage_b = pathlib.Path(retained_b[0])
        assert retained_stage_b.is_dir()
        proc_py_b.stdout.close()
        proc_py_b.stderr.close()
        time.sleep(0.25)
        proc_py_b.terminate()
        assert proc_py_b.wait(timeout=5.0) != 0
        assert retained_stage_b.is_dir(), "operator stop before confirmed drain must preserve retained stage dir"
    finally:
        if proc_py_b.poll() is None:
            proc_py_b.kill()
            proc_py_b.wait()


def test_linux_proc_stat_parser_handles_spaces_parens_zombies_subgroups_and_unreadable(tmp_path):
    proc = tmp_path / "proc"
    (proc / "100").mkdir(parents=True)
    (proc / "100" / "stat").write_text("100 (my (tricky) proc) S 1 50 50 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345\n")
    (proc / "101").mkdir(parents=True)
    (proc / "101" / "stat").write_text("101 (helper) R 1 60 50 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12346\n")
    (proc / "102").mkdir(parents=True)
    (proc / "102" / "stat").write_text("102 (dead) Z 1 50 50 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12347\n")
    (proc / "103").mkdir(parents=True)
    (proc / "103" / "stat").write_text("103 (other) S 1 99 99 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12348\n")

    pids, pgids = remote_setup._list_session_members_linux(50, 50, self_pid=999, self_pgid=999, proc_root=str(proc))
    assert pids == {100, 101}
    assert pgids == {50, 60}

    # Missing PID -> vanished; malformed/unreadable stat -> indeterminate (None, None)!
    assert remote_setup._read_proc_stat(77777, proc_root=str(proc)) == ("vanished", None)
    (proc / "104").mkdir(parents=True)
    (proc / "104" / "stat").write_text("104 (truncated", encoding="utf-8")
    assert remote_setup._read_proc_stat(104, proc_root=str(proc)) == ("unreadable", None)
    assert remote_setup._list_session_members_linux(50, 50, self_pid=999, self_pgid=999, proc_root=str(proc)) == (None, None)


@pytest.mark.parametrize("stored_boot_id", ["boot-same-uuid", "boot-different-container-uuid"])
def test_abandoned_building_fails_closed_even_when_locks_and_npu_idle(tmp_path, stored_boot_id):
    """Free locks + idle NPU + live CPU-only worker + `state.json == building` MUST preserve venv & state
    regardless of whether boot_id matches or differs across container views!
    """
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")

    stack_dir = work_root / "envs" / "demo-stack"
    venv_marker = stack_dir / "venv" / "live_writer.txt"
    venv_marker.parent.mkdir(parents=True)
    venv_marker.write_text("in-flight-cpu-worker", encoding="utf-8")
    state_path = stack_dir / "state.json"
    abandoned = {
        "schema_version": 1,
        "status": "building",
        "stack_id": "demo-stack",
        "stack_version": "0.1.0",
        "recipe_sha256": "1" * 64,
        "lock_sha256": "2" * 64,
        "request_id": "20261204T120000Z-0000000f",
        "supervisor_pid": 42424,
        "boot_id": stored_boot_id,
        "updated_at": "2026-12-03T00:00:00Z",
    }
    state_path.write_text(json.dumps(abandoned), encoding="utf-8")

    # Simulate a live CPU-only worker holding a file open while BOTH locks are free and NPU is idle.
    p = _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000023")
    res = remote_setup._cmd_apply(p)
    assert res["status"] == "failed"
    assert res["reason"] == "abandoned_building_requires_operator_recovery"
    assert res["persisted_state_status"] == "building"
    # Both venv and state.json MUST remain untouched!
    assert venv_marker.read_text(encoding="utf-8") == "in-flight-cpu-worker"
    assert json.loads(state_path.read_text(encoding="utf-8"))["request_id"] == "20261204T120000Z-0000000f"


def test_controlled_failed_auto_rebuilds_and_malformed_or_unrecognized_fails_closed(tmp_path):
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    # Failing smoke -> controlled post-mutation failure writes `failed`
    p_fail = _make_apply_payload(
        work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-0000000b", smoke_script="import sys; sys.exit(1)\n"
    )
    r_fail = remote_setup._cmd_apply(p_fail)
    assert r_fail["status"] == "failed"
    assert r_fail["persisted_state_status"] == "failed"

    # Retry after controlled `failed` -> automatically rebuilds cleanly!
    p_ok = _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000021")
    r_ok = remote_setup._cmd_apply(p_ok)
    assert r_ok["status"] == "ok"
    assert r_ok["persisted_state_status"] == "ready"

    # Malformed state.json fails closed
    (work_root / "envs" / "bad-json").mkdir(parents=True)
    (work_root / "envs" / "bad-json" / "state.json").write_text("{not-json", encoding="utf-8")
    r_bad = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, stack_id="bad-json"))
    assert r_bad["status"] == "failed" and r_bad["reason"] == "malformed_state"

    # Unrecognized populated stack dir fails closed
    (work_root / "envs" / "stranger").mkdir(parents=True)
    (work_root / "envs" / "stranger" / "stranger.txt").write_text("hands off", encoding="utf-8")
    r_str = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, stack_id="stranger"))
    assert r_str["status"] == "failed" and r_str["reason"] == "unrecognized_stack_dir"
    assert (work_root / "envs" / "stranger" / "stranger.txt").exists()


def test_post_mutation_state_write_enospc_keeps_building_and_reports_error(tmp_path, monkeypatch):
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    real_write = remote_setup._atomic_write_json

    def _fail_on_failed_state(path, payload, mode=0o600, **kwargs):
        if isinstance(payload, dict) and payload.get("status") == "failed":
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write(path, payload, mode=mode, **kwargs)

    monkeypatch.setattr(remote_setup, "_atomic_write_json", _fail_on_failed_state)
    p = _make_apply_payload(
        work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000015", smoke_script="import sys; sys.exit(1)\n"
    )
    res = remote_setup._cmd_apply(p)
    assert res["status"] == "failed"
    assert res["persisted_state_status"] == "building"
    assert res["state_write_error"]
    assert json.loads((work_root / "envs" / "demo-stack" / "state.json").read_text())["status"] == "building"


def test_safe_tar_extract_rejects_traversal_and_escaping_symlinks_and_corrupt_runtime_fails_closed(
    tmp_path, monkeypatch
):
    # Path traversal rejected (and missing dest_dir MUST NOT be created by extractor!)
    bad_tar = tmp_path / "traversal.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        info = tarfile.TarInfo("../escape.txt")
        info.size = 4
        tf.addfile(info, io.BytesIO(b"evil"))
    missing_dest = tmp_path / "missing_out"
    with pytest.raises(FileNotFoundError):
        remote_setup._safe_extract_tar_gz(str(bad_tar), str(missing_dest))
    assert not missing_dest.exists()

    out1 = tmp_path / "out1"
    out1.mkdir()
    with pytest.raises(ValueError, match="traversal"):
        remote_setup._safe_extract_tar_gz(str(bad_tar), str(out1))

    # Escaping symlink rejected
    sym_tar = tmp_path / "symlink.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        info = tarfile.TarInfo("python/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../../etc/passwd"
        tf.addfile(info)
    out2 = tmp_path / "out2"
    out2.mkdir()
    with pytest.raises(ValueError, match="escaping symlink"):
        remote_setup._safe_extract_tar_gz(str(sym_tar), str(out2))

    # Symlink-then-write tar attack rejected (member 1 creates dir symlink, member 2 writes through it!)
    sym_write_tar = tmp_path / "sym_write.tar.gz"
    with tarfile.open(sym_write_tar, "w:gz") as tf:
        s1 = tarfile.TarInfo("python/sub")
        s1.type = tarfile.SYMTYPE
        s1.linkname = "."
        tf.addfile(s1)
        f1 = tarfile.TarInfo("python/sub/pwn.txt")
        f1.size = 3
        tf.addfile(f1, io.BytesIO(b"bad"))
    out3 = tmp_path / "out3"
    out3.mkdir()
    with pytest.raises(ValueError, match="symlink component"):
        remote_setup._safe_extract_tar_gz(str(sym_write_tar), str(out3))

    # 2-hop chained symlink escape rejected regardless of archive member order!
    chain_tar = tmp_path / "chain.tar.gz"
    with tarfile.open(chain_tar, "w:gz") as tf:
        c1 = tarfile.TarInfo("a/b/hop1")
        c1.type = tarfile.SYMTYPE
        c1.linkname = "hop2"
        tf.addfile(c1)
        c2 = tarfile.TarInfo("a/b/hop2")
        c2.type = tarfile.SYMTYPE
        c2.linkname = "../../../../etc/passwd"
        tf.addfile(c2)
    out4 = tmp_path / "out4"
    out4.mkdir()
    with pytest.raises(ValueError, match="escaping"):
        remote_setup._safe_extract_tar_gz(str(chain_tar), str(out4))

    # Round-7 R2-4 POSIX symlink fixture 1: valid in-stage link through intervening symlink + `..`
    # (even when the dependent symlink appears BEFORE the intervening symlink in the archive!)
    valid_posix_tar = tmp_path / "valid_posix.tar.gz"
    with tarfile.open(valid_posix_tar, "w:gz") as tf:
        q_sym = tarfile.TarInfo("q")
        q_sym.type = tarfile.SYMTYPE
        q_sym.linkname = "top/../../d2/d3/ok.txt"
        tf.addfile(q_sym)
        top_sym = tarfile.TarInfo("top")
        top_sym.type = tarfile.SYMTYPE
        top_sym.linkname = "d1/d2/d3"
        tf.addfile(top_sym)
        ok_f = tarfile.TarInfo("d1/d2/d3/ok.txt")
        ok_f.size = 9
        tf.addfile(ok_f, io.BytesIO(b"inside-ok"))
    out_posix_ok = tmp_path / "out_posix_ok"
    out_posix_ok.mkdir()
    remote_setup._safe_extract_tar_gz(str(valid_posix_tar), str(out_posix_ok))
    assert (out_posix_ok / "q").read_bytes() == b"inside-ok"
    assert os.path.realpath(out_posix_ok / "q") == os.path.realpath(out_posix_ok / "d1" / "d2" / "d3" / "ok.txt")

    # Round-7 R2-4 POSIX symlink fixture 2: in-stage cyclic `ELOOP` link (`a/loop -> loop/..`)
    # MUST be rejected (lexical `..` collapse must NOT hide the cycle!).
    loop_tar = tmp_path / "eloop_posix.tar.gz"
    with tarfile.open(loop_tar, "w:gz") as tf:
        lp = tarfile.TarInfo("a/loop")
        lp.type = tarfile.SYMTYPE
        lp.linkname = "loop/.."
        tf.addfile(lp)
    out_posix_loop = tmp_path / "out_posix_loop"
    out_posix_loop.mkdir()
    with pytest.raises(ValueError, match="cyclic"):
        remote_setup._safe_extract_tar_gz(str(loop_tar), str(out_posix_loop))

    # Round-7 R2-4 POSIX symlink fixture 3: chained escape hidden behind `..` after intervening symlink
    # (`a/b/up -> ../..`, `a/b/escape -> up/..` lexically looks like `a/b` but OS escapes root!)
    esc_after_sym_tar = tmp_path / "esc_after_sym.tar.gz"
    with tarfile.open(esc_after_sym_tar, "w:gz") as tf:
        u1 = tarfile.TarInfo("a/b/up")
        u1.type = tarfile.SYMTYPE
        u1.linkname = "../.."
        tf.addfile(u1)
        u2 = tarfile.TarInfo("a/b/escape")
        u2.type = tarfile.SYMTYPE
        u2.linkname = "up/.."
        tf.addfile(u2)
    out_posix_esc = tmp_path / "out_posix_esc"
    out_posix_esc.mkdir()
    with pytest.raises(ValueError, match="escaping"):
        remote_setup._safe_extract_tar_gz(str(esc_after_sym_tar), str(out_posix_esc))

    # Existing corrupt published runtime fails closed (never overlay-extracts!)
    work_root = tmp_path / "work"
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    corrupt_dir = work_root / "bin" / f"uv-{uv_meta['version']}-{uv_meta['binary_sha256'][:12]}"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "uv").write_bytes(b"corrupt")
    with pytest.raises((FileNotFoundError, ValueError)):
        remote_setup._ensure_uv_runtime(str(work_root), uv_meta)

    # Round-7 R2-4: Pre-existing stage collision (`FileExistsError` at `mkdir`) MUST NOT roll back / delete
    # a stage directory that this invocation never created (for BOTH uv and Python)!
    work_col = tmp_path / "work_stage_collision"
    remote_setup._adopt_work_root(str(work_col), "20261204T120000Z-00000044")
    _seed_remote_blob(work_col, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_col, py_tar, py_meta["sha256"])
    fixed_tok = "112233445566"
    pre_uv_stage = work_col / "bin" / f".stage-uv-{os.getpid()}-{fixed_tok}"
    pre_uv_stage.mkdir(parents=True)
    uv_sentinel = pre_uv_stage / "sentinel.txt"
    uv_sentinel.write_text("keep-uv-stage", encoding="utf-8")
    pre_py_stage = work_col / "python" / f".stage-python-{os.getpid()}-{fixed_tok}"
    pre_py_stage.mkdir(parents=True)
    py_sentinel = pre_py_stage / "sentinel.txt"
    py_sentinel.write_text("keep-py-stage", encoding="utf-8")

    monkeypatch.setattr(remote_setup.secrets, "token_hex", lambda _n=6: fixed_tok)
    try:
        with pytest.raises(FileExistsError):
            remote_setup._ensure_uv_runtime(str(work_col), uv_meta)
        assert uv_sentinel.read_text(encoding="utf-8") == "keep-uv-stage"

        sup_col = remote_setup._Supervisor(str(work_col))
        with pytest.raises(FileExistsError):
            remote_setup._ensure_python_runtime(str(work_col), py_meta, sup_col, time.monotonic() + 30.0)
        assert py_sentinel.read_text(encoding="utf-8") == "keep-py-stage"
    finally:
        monkeypatch.undo()


def test_receive_blob_validates_size_digest_race_and_enospc_cleanup(tmp_path, monkeypatch):
    work_root = tmp_path / "work"
    # Unadopted non-empty work_root rejected BEFORE writing any byte!
    work_root.mkdir()
    (work_root / "stranger.txt").write_text("do-not-touch", encoding="utf-8")
    res_unadopted = remote_setup._cmd_receive_blob(str(work_root), "a" * 64, 5)
    assert not res_unadopted["ok"] and res_unadopted["reason"] == "invalid_work_root"

    work2 = tmp_path / "work2"
    remote_setup._adopt_work_root(str(work2), "20261204T120000Z-00000006")
    blob = b"hello offline wheel bytes"
    digest = hashlib.sha256(blob).hexdigest()

    # Good stream
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(blob)))
    ok1 = remote_setup._cmd_receive_blob(str(work2), digest, len(blob))
    assert ok1["ok"] and ok1["published"] == "created"

    # Concurrent duplicate upload reuses verified winner
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(blob)))
    ok2 = remote_setup._cmd_receive_blob(str(work2), digest, len(blob))
    assert ok2["ok"] and ok2["published"] == "reused"

    # Trailing bytes rejected & temp cleaned up
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(blob + b"extra")))
    bad_len = remote_setup._cmd_receive_blob(str(work2), "b" * 64, len(blob))
    assert not bad_len["ok"] and bad_len["reason"] == "size_mismatch"
    assert not list((work2 / "wheels" / "sha256").glob(".tmp.*"))


def test_ascending_device_lock_contention_releases_earlier_locks_immediately(tmp_path):
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    locks_dir = work_root / "locks"
    locks_dir.mkdir(mode=0o700)
    dev5 = locks_dir / "device-5"
    dev5.write_text("", encoding="utf-8")
    dev5.chmod(0o600)

    holder = subprocess.Popen(
        [sys.executable, "-c", "import fcntl, sys, time; f=open(sys.argv[1],'r+'); fcntl.flock(f, fcntl.LOCK_EX); print('OK', flush=True); time.sleep(30)", str(dev5)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "OK"
        p = _make_apply_payload(work_root, uv_meta, py_meta, whl, devices=[5, 3], request_id="20261204T120000Z-00000024")
        res = remote_setup._cmd_apply(p)
        assert res["status"] == "busy" and res["reason"] == "lock_busy"
        # Both locks/env and locks/device-3 MUST be immediately acquirable after rollback!
        for name in ("env", "device-3"):
            with open(locks_dir / name, "r+") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        holder.kill()
        holder.wait()


def test_post_sync_overlays_deterministic_cold_and_warm_cache_and_tamper_detection(tmp_path):
    """Overlapping base + vendor-overlay wheels MUST install identical winning overlay bytes
    across both cold and warm uv caches, and fail closed if an installed overlay file is tampered.
    """
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    base_whl = _build_pure_python_wheel(
        tmp_path,
        "base-triton",
        "3.6.0",
        "shared_triton",
        extra_files={
            "shared_triton/__init__.py": b"ORIGIN = 'upstream'\n",
            "shared_triton/compiler.py": b"BACKEND = 'upstream'\n",
            "shared_triton/only_base.py": b"BASE_HELPER = 42\n",
        },
    )
    overlay_whl = _build_pure_python_wheel(
        tmp_path,
        "vendor-triton",
        "3.6.0.post2",
        "shared_triton",
        extra_files={
            "shared_triton/__init__.py": b"ORIGIN = 'vendor-overlay'\n",
            "shared_triton/compiler.py": b"BACKEND = 'vendor-overlay'\n",
            "shared_triton/only_overlay.py": b"OVERLAY_OK = True\n",
        },
        requires=["base-triton==3.6.0"],
    )

    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    for src, sha in (
        (uv_whl, uv_meta["sha256"]),
        (py_tar, py_meta["sha256"]),
        (base_whl["_path"], base_whl["sha256"]),
        (overlay_whl["_path"], overlay_whl["sha256"]),
    ):
        _seed_remote_blob(work_root, src, sha)

    smoke_check = (
        "import json, os, shared_triton, shared_triton.compiler, shared_triton.only_base, shared_triton.only_overlay\n"
        "assert shared_triton.ORIGIN == 'vendor-overlay'\n"
        "assert shared_triton.compiler.BACKEND == 'vendor-overlay'\n"
        "assert shared_triton.only_base.BASE_HELPER == 42\n"
        "assert shared_triton.only_overlay.OVERLAY_OK is True\n"
        "devs = sorted(int(x) for x in os.environ['C2KERNEL_TARGET_DEVICES'].split(',') if x)\n"
        "print(json.dumps({'ok': True, 'verified_devices': devs}))\n"
    )
    clean_wheels = [{k: v for k, v in w.items() if not k.startswith("_")} for w in (base_whl, overlay_whl)]

    for stack_name, req_id in (("stack-cold", "20261204T120000Z-0000000e"), ("stack-warm", "20261204T120000Z-0000002a")):
        payload = _make_apply_payload(
            work_root, uv_meta, py_meta, base_whl, stack_id=stack_name, request_id=req_id, smoke_script=smoke_check
        )
        payload["wheels"] = clean_wheels
        payload["post_sync_overlays"] = ["vendor-triton"]
        res = remote_setup._cmd_apply(payload)
        assert res["status"] == "ok", res

    # Compare installed compiler.py bytes across cold and warm venvs: MUST be byte-identical!
    cold_files = list((work_root / "envs" / "stack-cold" / "venv").rglob("shared_triton/compiler.py"))
    warm_files = list((work_root / "envs" / "stack-warm" / "venv").rglob("shared_triton/compiler.py"))
    assert len(cold_files) == 1 and len(warm_files) == 1
    assert cold_files[0].read_bytes() == warm_files[0].read_bytes() == b"BACKEND = 'vendor-overlay'\n"

    # Tampering with installed overlay file MUST fail _verify_overlay_wheel_files!
    warm_files[0].write_bytes(b"BACKEND = 'upstream'\n")
    fl = tmp_path / "fl_check"
    fl.mkdir()
    shutil.copyfile(overlay_whl["_path"], fl / overlay_whl["filename"])
    sup = remote_setup._Supervisor(str(work_root))
    with pytest.raises(RuntimeError, match="overlay file digest mismatch"):
        remote_setup._verify_overlay_wheel_files(
            str(work_root / "envs" / "stack-warm" / "venv"),
            str(work_root / "envs" / "stack-warm" / "venv" / "bin" / "python"),
            str(fl),
            [clean_wheels[1]],
            sup,
            time.monotonic() + 30.0,
        )


def test_state_admission_rejects_partial_and_foreign_stack_failed_records(tmp_path):
    """Partial or foreign-stack `failed` state.json MUST NOT authorize `shutil.rmtree(venv)`."""
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    # 1. Partial failed record (missing stack_id, hashes, request_id, updated_at)
    s1 = work_root / "envs" / "stack-partial"
    (s1 / "venv").mkdir(parents=True)
    keep1 = s1 / "venv" / "keep.txt"
    keep1.write_text("precious", encoding="utf-8")
    (s1 / "state.json").write_text(json.dumps({"schema_version": 1, "status": "failed"}), encoding="utf-8")
    r1 = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, stack_id="stack-partial"))
    assert r1["status"] == "failed" and r1["reason"] == "malformed_state"
    assert keep1.read_text(encoding="utf-8") == "precious"

    # 2. Valid failed record belonging to a DIFFERENT stack copied into target stack
    s2 = work_root / "envs" / "stack-target"
    (s2 / "venv").mkdir(parents=True)
    keep2 = s2 / "venv" / "keep.txt"
    keep2.write_text("do-not-delete", encoding="utf-8")
    foreign = {
        "schema_version": 1,
        "status": "failed",
        "stack_id": "other-stack",
        "stack_version": "0.1.0",
        "recipe_sha256": "1" * 64,
        "lock_sha256": "2" * 64,
        "request_id": "20261204T120000Z-00000017",
        "error": "boom",
        "updated_at": "2026-12-03T00:00:00Z",
    }
    (s2 / "state.json").write_text(json.dumps(foreign), encoding="utf-8")
    r2 = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, stack_id="stack-target"))
    assert r2["status"] == "failed" and r2["reason"] == "malformed_state"
    assert keep2.read_text(encoding="utf-8") == "do-not-delete"


def test_drift_enospc_writes_building_first_and_matches_json_cli_and_disk(tmp_path, monkeypatch):
    from c2kernel import setup

    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    # Cold install -> ready
    r0 = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-0000001a"))
    assert r0["status"] == "ok"
    state_path = work_root / "envs" / "demo-stack" / "state.json"

    # Case A: ENOSPC while writing `building` BEFORE drift smoke starts -> disk & reply BOTH stay `ready`!
    real_write = remote_setup._atomic_write_json

    def _fail_building(path, payload, mode=0o600, **kwargs):
        if isinstance(payload, dict) and payload.get("status") == "building":
            raise OSError(errno.ENOSPC, "No space left on device (building)")
        return real_write(path, payload, mode=mode, **kwargs)

    monkeypatch.setattr(remote_setup, "_atomic_write_json", _fail_building)
    res_pre = remote_setup._cmd_apply(
        _make_apply_payload(
            work_root,
            uv_meta,
            py_meta,
            whl,
            request_id="20261204T120000Z-00000011",
            preflight_script=_ok_preflight_script(facts_extra=", 'driver': '26.9'"),
        )
    )
    assert res_pre["status"] == "failed"
    assert res_pre["persisted_state_status"] == "ready"
    assert "No space left" in (res_pre.get("state_write_error") or "")
    assert json.loads(state_path.read_text(encoding="utf-8"))["status"] == "ready"

    # Case B: `building` succeeds, drift smoke fails, then `failed` write hits ENOSPC -> disk & reply BOTH say `building`!
    (work_root / "envs" / "demo-stack" / "smoke.py").write_text("import sys; sys.exit(1)\n", encoding="utf-8")

    def _fail_failed(path, payload, mode=0o600, **kwargs):
        if isinstance(payload, dict) and payload.get("status") == "failed":
            raise OSError(errno.ENOSPC, "No space left on device (failed)")
        return real_write(path, payload, mode=mode, **kwargs)

    monkeypatch.setattr(remote_setup, "_atomic_write_json", _fail_failed)
    res_post = remote_setup._cmd_apply(
        _make_apply_payload(
            work_root,
            uv_meta,
            py_meta,
            whl,
            request_id="20261204T120000Z-00000010",
            preflight_script=_ok_preflight_script(facts_extra=", 'driver': '26.9'"),
        )
    )
    assert res_post["status"] == "failed"
    assert res_post["persisted_state_status"] == "building"
    assert "No space left" in (res_post.get("state_write_error") or "")
    assert json.loads(state_path.read_text(encoding="utf-8"))["status"] == "building"

    # Human CLI summary MUST surface state_write_error!
    summary = setup.format_setup_summary({**res_post, "host": "box", "profile": "demo", "stack_id": "demo-stack", "stack_version": "0.1.0"})
    assert "StateErr:" in summary
    assert "No space left" in summary


def test_adoption_temp_race_preflight_before_adopt_early_lock_tmp_and_disk_preservation(tmp_path):
    # 1. Interrupted adopter's temp marker in otherwise empty root is recognized as adoptable (not unrecognized_nonempty).
    r_dir = tmp_path / "r_adopt"
    r_dir.mkdir(mode=0o700)
    (r_dir / ".c2kernel-work-root.tmp.12345.0123456789ab").write_text("partial", encoding="utf-8")
    assert remote_setup._inspect_work_root_marker(str(r_dir))[0] == "empty_root"
    marker = remote_setup._adopt_work_root(str(r_dir), "20261204T120000Z-00000007")
    assert marker["managed_by"] == "c2kernel"

    # Real stranger file alongside temp marker is STILL rejected!
    r_stranger = tmp_path / "r_stranger"
    r_stranger.mkdir(mode=0o700)
    (r_stranger / ".c2kernel-work-root.tmp.12345.0123456789ab").write_text("partial", encoding="utf-8")
    (r_stranger / "colleague.txt").write_text("hands off", encoding="utf-8")
    assert remote_setup._inspect_work_root_marker(str(r_stranger))[0] == "unrecognized_nonempty"

    # 2. Failed preflight (e.g. unmounted volume) BEFORE adoption MUST NOT create missing work_root!
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    unmounted_root = tmp_path / "unmounted_data" / "c2kernel"
    bad_pf = "import json; print(json.dumps({'preflight_ok': False, 'error': 'volume not mounted', 'resolved_devices': []}))\n"
    res_unm = remote_setup._cmd_apply(
        _make_apply_payload(unmounted_root, uv_meta, py_meta, whl, preflight_script=bad_pf)
    )
    assert res_unm["status"] == "failed" and res_unm["reason"] == "preflight_failed"
    assert not unmounted_root.exists()

    # 3. Early lock refusal MUST NOT remove a pre-existing work_root/tmp/<request_id> directory!
    work_root = tmp_path / "work_keep_tmp"
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    locks_dir = work_root / "locks"
    locks_dir.mkdir(mode=0o700)
    env_lock = locks_dir / "env"
    env_lock.write_text("", encoding="utf-8")
    env_lock.chmod(0o600)
    foreign_tmp = work_root / "tmp" / "20261204T120000Z-0000000c"
    foreign_tmp.mkdir(parents=True)
    sentinel = foreign_tmp / "keep.txt"
    sentinel.write_text("untouched", encoding="utf-8")

    holder = subprocess.Popen(
        [sys.executable, "-c", "import fcntl, sys, time; f=open(sys.argv[1],'r+'); fcntl.flock(f, fcntl.LOCK_EX); print('OK', flush=True); time.sleep(30)", str(env_lock)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "OK"
        res_busy = remote_setup._cmd_apply(
            _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-0000000c")
        )
        assert res_busy["status"] == "busy"
        assert sentinel.read_text(encoding="utf-8") == "untouched"
    finally:
        holder.kill()
        holder.wait()

    # 4. Pre-seeded blobs with insufficient unpack disk space preserves prior ready stack untouched!
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])
    r_ok = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000018"))
    assert r_ok["status"] == "ok"
    r_low = remote_setup._cmd_apply(
        _make_apply_payload(
            work_root,
            uv_meta,
            py_meta,
            whl,
            recipe_sha="9" * 64,
            request_id="20261204T120000Z-0000001c",
            min_free_bytes=10**18,
        )
    )
    assert r_low["status"] == "failed" and r_low["reason"] == "insufficient_disk_space"
    assert r_low["persisted_state_status"] == "ready"
    assert json.loads((work_root / "envs" / "demo-stack" / "state.json").read_text())["request_id"] == "20261204T120000Z-00000018"


def test_profile_visibility_env_vars_forwarded_narrowly_and_ambient_stripped(tmp_path, monkeypatch):
    """Profile-declared visibility env vars (e.g. an unfamiliar 4th vendor var) are preserved
    for BOTH preflight and smoke while unrelated ambient env vars stay stripped.
    """
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    monkeypatch.setenv("DEMO_ACCEL_VISIBLE_DEVICES", "7")
    monkeypatch.setenv("UNRELATED_AMBIENT_SECRET", "must-not-leak")

    pf_script = (
        "import json, os\n"
        "assert os.environ.get('DEMO_ACCEL_VISIBLE_DEVICES') == '7'\n"
        "assert 'UNRELATED_AMBIENT_SECRET' not in os.environ\n"
        "print(json.dumps({'preflight_ok': True, 'resolved_devices': [3], 'occupancy': 'idle', "
        "'occupancy_detail': 'ok', 'stable_host_facts': {'arch': 'aarch64'}}))\n"
    )
    smoke_script = (
        "import json, os, pathlib\n"
        "assert os.environ.get('DEMO_ACCEL_VISIBLE_DEVICES') == '7'\n"
        "assert 'UNRELATED_AMBIENT_SECRET' not in os.environ\n"
        "pathlib.Path(os.environ['C2KERNEL_SMOKE_RESULT_FILE']).write_text("
        "json.dumps({'ok': True, 'verified_devices': [3]}))\n"
        "print('noisy stdout should not break result file channel!')\n"
    )
    payload = _make_apply_payload(
        work_root, uv_meta, py_meta, whl, preflight_script=pf_script, smoke_script=smoke_script
    )
    payload["visibility_env_vars"] = ["DEMO_ACCEL_VISIBLE_DEVICES"]
    res = remote_setup._cmd_apply(payload)
    assert res["status"] == "ok", res


def test_check_only_skips_blob_hashing_expired_deadline_has_no_grace_and_drift_rejects_symlink(tmp_path, monkeypatch):
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    # 1. check_blobs=False (used by --check-only) MUST NOT hash cached blobs!
    def _forbid_hash(*_a, **_kw):
        raise AssertionError("_file_sha256_and_size must not be called when check_blobs=False")

    monkeypatch.setattr(remote_setup, "_file_sha256_and_size", _forbid_hash)
    insp = remote_setup._cmd_inspect(
        {
            "work_root": str(work_root),
            "stack_id": "demo-stack",
            "recipe_sha256": "1" * 64,
            "lock_sha256": "2" * 64,
            "devices": [3],
            "check_blobs": False,
            "preflight_script": _ok_preflight_script(),
            "required_artifacts": [{"sha256": whl["sha256"], "size": whl["size"]}],
        }
    )
    assert insp["ok"] is True
    assert insp["present_digests"] == [] and insp["missing_digests"] == []
    assert insp["disk"]["mountpoint"]
    monkeypatch.undo()

    # 2. Already-expired deadline fails immediately with timeout (zero +10s grace to start new steps!)
    p_exp = _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000016")
    p_exp["timeout_sec"] = 0.0
    t0 = time.monotonic()
    r_exp = remote_setup._cmd_apply(p_exp)
    assert r_exp["status"] == "failed" and r_exp["reason"] == "timeout"
    assert time.monotonic() - t0 < 3.0

    # 3. Symlinked stack_dir fails closed on inspection and apply!
    real_other = tmp_path / "elsewhere"
    real_other.mkdir()
    (work_root / "envs").mkdir(parents=True, exist_ok=True)
    os.symlink(real_other, work_root / "envs" / "sym-stack")
    r_sym = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, stack_id="sym-stack"))
    assert r_sym["status"] == "failed" and r_sym["reason"] == "unrecognized_stack_dir"


def test_expired_deadline_during_preflight_or_hashing_preserves_ready_stack_for_rebuild_and_drift(tmp_path, monkeypatch):
    """R2-2: Crossing deadline during read-only preflight or blob hashing MUST preserve an existing
    `ready` stack byte-for-byte on both rebuild and drift paths.
    """
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    r0 = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000020"))
    assert r0["status"] == "ok"
    state_path = work_root / "envs" / "demo-stack" / "state.json"
    venv_sentinel = work_root / "envs" / "demo-stack" / "venv" / "keep_ready.txt"
    venv_sentinel.write_text("intact-ready-venv", encoding="utf-8")
    before_state_bytes = state_path.read_bytes()

    slow_pf = (
        "import json, time\n"
        "time.sleep(0.25)\n"
        "print(json.dumps({'preflight_ok': True, 'resolved_devices': [3], 'occupancy': 'idle', "
        "'occupancy_detail': 'ok', 'stable_host_facts': {'arch': 'aarch64', 'cann': '9.9.9'}}))\n"
    )

    # 1. Different recipe (rebuild) with 0.10s budget while preflight takes 0.25s -> timeout, state & venv untouched!
    p_reb = _make_apply_payload(
        work_root, uv_meta, py_meta, whl, recipe_sha="9" * 64, request_id="20261204T120000Z-00000027", preflight_script=slow_pf
    )
    p_reb["timeout_sec"] = 0.10
    r_reb = remote_setup._cmd_apply(p_reb)
    assert r_reb["status"] == "failed" and r_reb["reason"] == "timeout"
    assert r_reb["persisted_state_status"] == "ready"
    assert state_path.read_bytes() == before_state_bytes
    assert venv_sentinel.read_text(encoding="utf-8") == "intact-ready-venv"

    # 2. Same recipe (drift) with 0.10s budget while preflight takes 0.25s -> timeout, state & venv untouched!
    p_dr = _make_apply_payload(
        work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000025", preflight_script=slow_pf
    )
    p_dr["timeout_sec"] = 0.10
    r_dr = remote_setup._cmd_apply(p_dr)
    assert r_dr["status"] == "failed" and r_dr["reason"] == "timeout"
    assert r_dr["persisted_state_status"] == "ready"
    assert state_path.read_bytes() == before_state_bytes
    assert venv_sentinel.read_text(encoding="utf-8") == "intact-ready-venv"

    # 3. Deadline expires during blob hashing on rebuild -> timeout, state & venv untouched!
    real_hash = remote_setup._file_sha256_and_size

    def _slow_hash(path, *, dir_fd=None, deadline=None):
        time.sleep(0.2)
        return real_hash(path, dir_fd=dir_fd, deadline=deadline)

    monkeypatch.setattr(remote_setup, "_file_sha256_and_size", _slow_hash)
    p_hash = _make_apply_payload(work_root, uv_meta, py_meta, whl, recipe_sha="8" * 64, request_id="20261204T120000Z-00000026")
    p_hash["timeout_sec"] = 0.15
    r_hash = remote_setup._cmd_apply(p_hash)
    assert r_hash["status"] == "failed" and r_hash["reason"] == "timeout"
    assert r_hash["persisted_state_status"] == "ready"
    assert state_path.read_bytes() == before_state_bytes
    assert venv_sentinel.read_text(encoding="utf-8") == "intact-ready-venv"
    monkeypatch.undo()

    # 4. Deterministic expiry right at the durable `building` boundary (during `_read_boot_id`,
    # AFTER `req_tmp_dir` exists and immediately before atomic `os.replace`) for BOTH drift and rebuild!
    clock_offset = [0.0]
    real_monotonic = time.monotonic
    real_read_boot_id = remote_setup._read_boot_id

    def _advancing_boot_id(proc_root="/proc"):
        clock_offset[0] += 100.0
        return real_read_boot_id(proc_root=proc_root)

    monkeypatch.setattr(remote_setup.time, "monotonic", lambda: real_monotonic() + clock_offset[0])
    monkeypatch.setattr(remote_setup, "_read_boot_id", _advancing_boot_id)

    # 4a. Drift transition boundary expiry -> state & venv preserved byte-for-byte, req_tmp cleaned up!
    p_dr_edge = _make_apply_payload(
        work_root,
        uv_meta,
        py_meta,
        whl,
        request_id="20261204T120000Z-00000013",
        preflight_script=_ok_preflight_script(facts_extra=", 'driver': '27.1'"),
    )
    p_dr_edge["timeout_sec"] = 5.0
    r_dr_edge = remote_setup._cmd_apply(p_dr_edge)
    assert r_dr_edge["status"] == "failed" and r_dr_edge["reason"] == "timeout"
    assert r_dr_edge["persisted_state_status"] == "ready"
    assert r_dr_edge["state_write_error"] is None
    assert state_path.read_bytes() == before_state_bytes
    assert venv_sentinel.read_text(encoding="utf-8") == "intact-ready-venv"
    assert not (work_root / "tmp" / "20261204T120000Z-00000013").exists()

    # 4b. Rebuild transition boundary expiry -> state & venv preserved byte-for-byte, req_tmp cleaned up!
    p_reb_edge = _make_apply_payload(
        work_root, uv_meta, py_meta, whl, recipe_sha="7" * 64, request_id="20261204T120000Z-00000014"
    )
    p_reb_edge["timeout_sec"] = 5.0
    r_reb_edge = remote_setup._cmd_apply(p_reb_edge)
    assert r_reb_edge["status"] == "failed" and r_reb_edge["reason"] == "timeout"
    assert r_reb_edge["persisted_state_status"] == "ready"
    assert r_reb_edge["state_write_error"] is None
    assert state_path.read_bytes() == before_state_bytes
    assert venv_sentinel.read_text(encoding="utf-8") == "intact-ready-venv"
    assert not (work_root / "tmp" / "20261204T120000Z-00000014").exists()
    monkeypatch.undo()

    # 5. Round-5 Blocker: deadline expires INSIDE the final volume check right before `building` `os.replace`
    # on BOTH drift and rebuild -> MUST preserve prior `ready` bytes untouched (never commit `building`/`failed`)!
    real_verify = remote_setup._verify_expected_mount
    real_atomic_write = remote_setup._atomic_write_json

    for branch, req_id_b, extra_kw in (
        ("drift", "20261204T120000Z-00000031", {"preflight_script": _ok_preflight_script(facts_extra=", 'driver': '27.2'")}),
        ("rebuild", "20261204T120000Z-00000032", {"recipe_sha": "6" * 64}),
    ):
        clock_off = [0.0]
        in_building_write = [False]

        def _wrap_write(path, payload, mode=0o600, **kwargs):
            if isinstance(payload, dict) and payload.get("status") == "building":
                in_building_write[0] = True
            try:
                return real_atomic_write(path, payload, mode=mode, **kwargs)
            finally:
                in_building_write[0] = False

        def _expire_inside_final_volume_check(path, **kwargs):
            res = real_verify(path, **kwargs)
            if in_building_write[0]:
                clock_off[0] += 100.0
            return res

        monkeypatch.setattr(remote_setup.time, "monotonic", lambda _co=clock_off: real_monotonic() + _co[0])
        monkeypatch.setattr(remote_setup, "_atomic_write_json", _wrap_write)
        monkeypatch.setattr(remote_setup, "_verify_expected_mount", _expire_inside_final_volume_check)
        p_b = _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id=req_id_b, **extra_kw)
        p_b["timeout_sec"] = 5.0
        r_b = remote_setup._cmd_apply(p_b)
        monkeypatch.undo()
        assert r_b["status"] == "failed" and r_b["reason"] == "timeout", f"{branch}: {r_b}"
        assert r_b["persisted_state_status"] == "ready", f"{branch}: {r_b}"
        assert r_b["state_write_error"] is None
        assert state_path.read_bytes() == before_state_bytes
        assert venv_sentinel.read_text(encoding="utf-8") == "intact-ready-venv"
        assert not (work_root / "tmp" / req_id_b).exists()

    # 6. Round-5 Blocker: deadline expires right as scratch cleanup returns BEFORE `ready` publication
    # on BOTH drift and rebuild -> MUST NOT publish `ok` / `ready`; commits controlled `failed`!
    real_remove = remote_setup._remove_req_tmp_strict
    for branch, req_id_r, extra_kw in (
        ("drift", "20261204T120000Z-00000033", {"preflight_script": _ok_preflight_script(facts_extra=", 'driver': '27.3'")}),
        ("rebuild", "20261204T120000Z-00000034", {"recipe_sha": "5" * 64}),
    ):
        # Seed a fresh clean ready stack before each subcase
        state_path.write_bytes(before_state_bytes)
        clock_off2 = [0.0]

        def _expire_after_cleanup(req_dir, _co=clock_off2):
            real_remove(req_dir)
            _co[0] += 100.0

        monkeypatch.setattr(remote_setup.time, "monotonic", lambda _co=clock_off2: real_monotonic() + _co[0])
        monkeypatch.setattr(remote_setup, "_remove_req_tmp_strict", _expire_after_cleanup)
        p_r = _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id=req_id_r, **extra_kw)
        p_r["timeout_sec"] = 5.0
        r_r = remote_setup._cmd_apply(p_r)
        monkeypatch.undo()
        assert r_r["status"] == "failed" and r_r["reason"] == "timeout", f"{branch}: {r_r}"
        assert r_r["persisted_state_status"] == "failed", f"{branch}: {r_r}"
        assert json.loads(state_path.read_text(encoding="utf-8"))["status"] == "failed"


def test_managed_layout_rejects_symlinked_leaves_and_venv_and_foreign_lock_owner(tmp_path, monkeypatch):
    """R2-6: Symlinked activate-c2kernel.sh, smoke.py, or venv MUST fail both reuse and drift;
    foreign-owned lock files MUST be rejected.
    """
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    r0 = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-0000001a"))
    assert r0["status"] == "ok"
    stack_dir = work_root / "envs" / "demo-stack"
    py_dir = r0["state"]["python_runtime_dir"]
    outside_file = tmp_path / "outside.sh"
    outside_file.write_text("echo EVIL\n", encoding="utf-8")
    outside_dir = tmp_path / "outside_venv"
    outside_dir.mkdir()

    # 1. Symlinked activate-c2kernel.sh rejected
    act = stack_dir / "activate-c2kernel.sh"
    act_orig = act.read_text(encoding="utf-8")
    act.unlink()
    os.symlink(outside_file, act)
    assert remote_setup._verify_managed_stack_layout(str(work_root), "demo-stack", py_dir) is False
    act.unlink()
    act.write_text(act_orig, encoding="utf-8")
    assert remote_setup._verify_managed_stack_layout(str(work_root), "demo-stack", py_dir) is True

    # 2. Symlinked smoke.py rejected
    smk = stack_dir / "smoke.py"
    smk_orig = smk.read_text(encoding="utf-8")
    smk.unlink()
    os.symlink(outside_file, smk)
    assert remote_setup._verify_managed_stack_layout(str(work_root), "demo-stack", py_dir) is False
    smk.unlink()
    smk.write_text(smk_orig, encoding="utf-8")
    assert remote_setup._verify_managed_stack_layout(str(work_root), "demo-stack", py_dir) is True

    # 3. Symlinked venv directory rejected
    venv_path = stack_dir / "venv"
    venv_backup = tmp_path / "venv_backup"
    shutil.move(str(venv_path), str(venv_backup))
    os.symlink(outside_dir, venv_path)
    assert remote_setup._verify_managed_stack_layout(str(work_root), "demo-stack", py_dir) is False
    venv_path.unlink()
    shutil.move(str(venv_backup), str(venv_path))
    assert remote_setup._verify_managed_stack_layout(str(work_root), "demo-stack", py_dir) is True

    # 4. World-writable (o+w) lock files MUST be refused BEFORE fchmod or flock, leaving mode unchanged!
    locks_dir = work_root / "locks"
    locks_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(locks_dir, 0o700)
    env_lock = locks_dir / "env"
    dev_lock = locks_dir / "device-3"
    env_lock.touch()
    dev_lock.touch()
    os.chmod(env_lock, 0o666)
    os.chmod(dev_lock, 0o666)

    sup_ww = remote_setup._Supervisor(str(work_root))
    with pytest.raises(ValueError, match="world-writable lock file"):
        sup_ww.acquire_env_lock()
    assert stat.S_IMODE(os.lstat(env_lock).st_mode) == 0o666

    os.chmod(env_lock, 0o600)
    sup_ww.acquire_env_lock()
    try:
        with pytest.raises(ValueError, match="world-writable lock file"):
            sup_ww.acquire_device_locks([3])
        assert stat.S_IMODE(os.lstat(dev_lock).st_mode) == 0o666
    finally:
        sup_ww.release_all_locks()
    os.chmod(dev_lock, 0o600)

    # 5. Foreign-owned lock files BENEATH a caller-owned 0700 locks/ dir MUST fail at file ownership check!
    real_fstat = os.fstat
    real_uid = os.getuid()

    def _foreign_regular_file_fstat(fd):
        st = real_fstat(fd)
        if stat.S_ISREG(st.st_mode):
            vals = list(st)
            vals[stat.ST_UID] = real_uid + 9999
            return os.stat_result(vals)
        return st

    monkeypatch.setattr(os, "fstat", _foreign_regular_file_fstat)
    sup_for = remote_setup._Supervisor(str(work_root))
    with pytest.raises(ValueError, match="lock file must be owned by current user"):
        sup_for.acquire_env_lock()
    monkeypatch.undo()

    # Now let locks/env succeed while making ONLY locks/device-3 appear foreign-owned!
    dev_ino = os.lstat(dev_lock).st_ino

    def _foreign_dev_lock_fstat(fd):
        st = real_fstat(fd)
        if stat.S_ISREG(st.st_mode) and st.st_ino == dev_ino:
            vals = list(st)
            vals[stat.ST_UID] = real_uid + 9999
            return os.stat_result(vals)
        return st

    sup_for2 = remote_setup._Supervisor(str(work_root))
    sup_for2.acquire_env_lock()
    try:
        monkeypatch.setattr(os, "fstat", _foreign_dev_lock_fstat)
        with pytest.raises(ValueError, match="lock file must be owned by current user"):
            sup_for2.acquire_device_locks([3])
    finally:
        monkeypatch.undo()
        sup_for2.release_all_locks()


def test_cleanup_runs_before_failed_publication_and_cleanup_error_retains_building(tmp_path, monkeypatch):
    """R2-7: Controlled failure removes req_tmp_dir BEFORE writing `failed`; if workspace cleanup fails,
    the stack retains blocking `building` and surfaces `cleanup_error` in JSON and CLI summary.
    """
    from c2kernel import setup

    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    # 1. Verify req_tmp_dir is ALREADY deleted BEFORE failed_state is written on normal controlled failure!
    tmp_existed_at_failed_write = []
    real_write = remote_setup._atomic_write_json

    def _observe_write(path, payload, mode=0o600, **kwargs):
        if isinstance(payload, dict) and payload.get("status") == "failed":
            tmp_existed_at_failed_write.append((work_root / "tmp" / "20261204T120000Z-0000001f").exists())
        return real_write(path, payload, mode=mode, **kwargs)

    monkeypatch.setattr(remote_setup, "_atomic_write_json", _observe_write)
    r_ord = remote_setup._cmd_apply(
        _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-0000001f", smoke_script="import sys; sys.exit(1)\n")
    )
    assert r_ord["status"] == "failed" and r_ord["persisted_state_status"] == "failed"
    assert tmp_existed_at_failed_write == [False]
    monkeypatch.undo()

    # 2. Real `_remove_req_tmp_strict` against an inaccessible `tmp/` parent (chmod 0000 during smoke failure):
    # MUST NOT treat EACCES as absent — retains blocking `building`, surfaces `cleanup_error`, leaves req_tmp intact!
    # Condition on actual OS permission denial so privileged (root) runners stay portable; deterministic EACCES
    # propagation is covered unconditionally by `test_remove_req_tmp_strict_propagates_lstat_eacces_deterministically`.
    probe_dir = tmp_path / "perm_probe"
    probe_dir.mkdir(mode=0o700)
    (probe_dir / "child").write_text("x", encoding="utf-8")
    os.chmod(probe_dir, 0o000)
    mode_000_denies = False
    try:
        os.lstat(probe_dir / "child")
    except PermissionError:
        mode_000_denies = True
    finally:
        os.chmod(probe_dir, 0o700)

    if mode_000_denies:
        tmp_parent = work_root / "tmp"
        req_dir_expected = tmp_parent / "20261204T120000Z-0000000d"
        chmod_smoke = (
            "import os, pathlib, sys\n"
            f"req_dir = pathlib.Path({str(req_dir_expected)!r})\n"
            "(req_dir / 'sentinel.txt').write_text('still-here', encoding='utf-8')\n"
            f"os.chmod({str(tmp_parent)!r}, 0o000)\n"
            "sys.exit(1)\n"
        )
        try:
            r_clean = remote_setup._cmd_apply(
                _make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-0000000d", smoke_script=chmod_smoke)
            )
        finally:
            if tmp_parent.exists():
                os.chmod(tmp_parent, 0o700)
            if req_dir_expected.exists():
                os.chmod(req_dir_expected, 0o700)
        assert r_clean["status"] == "failed"
        assert r_clean["persisted_state_status"] == "building"
        assert r_clean.get("cleanup_error"), f"expected cleanup_error on EACCES, got {r_clean}"
        state_disk = json.loads((work_root / "envs" / "demo-stack" / "state.json").read_text(encoding="utf-8"))
        assert state_disk["status"] == "building"
        assert (req_dir_expected / "sentinel.txt").read_text(encoding="utf-8") == "still-here"
        summary = setup.format_setup_summary(
            {**r_clean, "host": "box", "profile": "demo", "stack_id": "demo-stack", "stack_version": "0.1.0"}
        )
        assert "CleanupErr:" in summary


def test_remove_req_tmp_strict_propagates_lstat_eacces_deterministically(tmp_path, monkeypatch):
    """R2-7 portable test: `_remove_req_tmp_strict` propagates EACCES from `os.lstat` even under root UID."""
    target = tmp_path / "req-eacces"
    target.mkdir()

    def _raise_eacces(_path):
        raise PermissionError(errno.EACCES, "simulated root-safe lstat EACCES")

    monkeypatch.setattr(os, "lstat", _raise_eacces)
    with pytest.raises(PermissionError):
        remote_setup._remove_req_tmp_strict(str(target))


def test_ordinary_inspect_skips_blob_hashing_for_ready_drift_and_recovery_candidates(tmp_path, monkeypatch):
    """R2-8: Ordinary inspect (`check_blobs=True`) skips blob hashing when stack is ready, drift, or building."""
    work_root = tmp_path / "work"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_root), "20261204T120000Z-00000006")
    _seed_remote_blob(work_root, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_root, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_root, whl["_path"], whl["sha256"])

    r0 = remote_setup._cmd_apply(_make_apply_payload(work_root, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000020"))
    assert r0["status"] == "ok"

    def _forbid_hash(*_a, **_kw):
        raise AssertionError("blob hashing should be skipped for ready/drift/recovery candidates")

    monkeypatch.setattr(remote_setup, "_file_sha256_and_size", _forbid_hash)
    base_insp = {
        "work_root": str(work_root),
        "stack_id": "demo-stack",
        "recipe_sha256": "1" * 64,
        "lock_sha256": "2" * 64,
        "devices": [3],
        "check_blobs": True,
        "required_artifacts": [{"sha256": whl["sha256"], "size": whl["size"]}],
    }

    # 1. Ready candidate
    res_ready = remote_setup._cmd_inspect({**base_insp, "preflight_script": _ok_preflight_script()})
    assert res_ready["verified_ready_matches"] is True and res_ready["missing_digests"] == []

    # 2. Drift candidate
    res_drift = remote_setup._cmd_inspect(
        {**base_insp, "preflight_script": _ok_preflight_script(facts_extra=", 'driver': '27.0'")}
    )
    assert res_drift["same_recipe_drift_candidate"] is True and res_drift["missing_digests"] == []

    # 3. Abandoned building candidate
    st_path = work_root / "envs" / "demo-stack" / "state.json"
    st = json.loads(st_path.read_text(encoding="utf-8"))
    st["status"] = "building"
    st["supervisor_pid"] = 12345
    st["boot_id"] = "boot-x"
    st_path.write_text(json.dumps(st), encoding="utf-8")
    res_ab = remote_setup._cmd_inspect({**base_insp, "preflight_script": _ok_preflight_script()})
    assert res_ab["state"]["status"] == "building" and res_ab["missing_digests"] == []


def test_drain_session_never_signals_pgid_after_reap_on_indeterminate_scan(tmp_path, monkeypatch):
    """R3/R4/R2-1:
    1. When `_reap_child` reaps the child before an indeterminate scan, `_drain_session` MUST NOT
       send a blind `killpg` to the now-unproven numeric PGID; an unreaped child still gets killed.
    2. After an observation gap (`require_proven_ownership=True` during hold retries), visibility
       returning with a reused numeric SID/PGID (new starttime) MUST receive ZERO signals and keep
       holding locks, while confirmed empty visibility releases automatically.
    """
    events = []

    class _ReapedInWaitProc:
        def __init__(self, pid):
            self.pid = pid
            self.returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            events.append("reap")
            self.returncode = 0
            return 0

    class _StillAliveProc:
        def __init__(self, pid):
            self.pid = pid
            self.returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            if self.returncode is None:
                raise subprocess.TimeoutExpired(["child"], timeout)
            return self.returncode

    monkeypatch.setattr(remote_setup, "_discover_session_members", lambda *_a, **_kw: (None, None, None))
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: events.append(("killpg", pgid, sig)))
    monkeypatch.setattr(os, "kill", lambda pid, sig: events.append(("kill", pid, sig)))

    # Case 1: Child reaped inside `_reap_child` -> zero killpg, returns False!
    p1 = _ReapedInWaitProc(424242)
    drained1 = remote_setup._drain_session(424242, 424242, p1, allow_blind_killpg=True)
    assert drained1 is False
    assert events == ["reap"], f"blind killpg fired after reap: {events}"

    # Case 2: Child genuinely unreaped after `_reap_child` -> killpg allowed before reap, returns False!
    events.clear()
    p2 = _StillAliveProc(535353)
    drained2 = remote_setup._drain_session(535353, 535353, p2, allow_blind_killpg=True)
    assert drained2 is False
    assert events == [("killpg", 535353, signal.SIGKILL)]

    # Case 3: Real Linux `/proc` table visibility returning AFTER an observation gap with a REUSED numeric SID/PGID
    # (different starttime=9999 vs original child_start_time=1000) -> ZERO signals sent, keeps holding!
    monkeypatch.undo()
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: events.append(("killpg", pgid, sig)))
    monkeypatch.setattr(os, "kill", lambda pid, sig: events.append(("kill", pid, sig)))
    events.clear()

    fake_proc = tmp_path / "fake_proc"
    fake_proc.mkdir()
    reused_dir = fake_proc / "424242"
    reused_dir.mkdir()
    # Format: pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime
    # fields after ') ': [0]=state [1]=ppid [2]=pgrp [3]=session ... [19]=starttime
    stat_fields_reused = ["S", "1", "424242", "424242"] + ["0"] * 15 + ["9999"]
    (reused_dir / "stat").write_text("424242 (unrelated) " + " ".join(stat_fields_reused) + "\n", encoding="utf-8")

    # 3a-i. Conflicting leader starttime on INITIAL drain (`require_proven_ownership=False`) ->
    # positive evidence of numeric ID reuse MUST veto signalling immediately and route to hold!
    drained_initial_reused = remote_setup._drain_session(
        424242,
        424242,
        p1,
        grace_sec=0.05,
        drain_timeout_sec=0.1,
        proc_root=str(fake_proc),
        allow_blind_killpg=True,
        require_proven_ownership=False,
        child_start_time=1000,
    )
    assert drained_initial_reused is False
    assert events == [], f"initial drain must veto signalling on conflicting leader starttime: {events}"

    # 3a-ii. Reused numeric SID/PGID during extended hold (`require_proven_ownership=True`) -> ZERO signals!
    drained_reused = remote_setup._drain_session(
        424242,
        424242,
        p1,
        grace_sec=0.05,
        drain_timeout_sec=0.1,
        proc_root=str(fake_proc),
        allow_blind_killpg=False,
        require_proven_ownership=True,
        child_start_time=1000,
    )
    assert drained_reused is False
    assert events == [], f"reused numeric SID/PGID must NEVER be signalled after gap: {events}"

    # 3b. Once `/proc` becomes confirmed empty -> releases automatically (returns True)!
    shutil.rmtree(reused_dir)
    drained_empty = remote_setup._drain_session(
        424242,
        424242,
        p1,
        grace_sec=0.05,
        drain_timeout_sec=0.1,
        proc_root=str(fake_proc),
        allow_blind_killpg=False,
        require_proven_ownership=True,
        child_start_time=1000,
    )
    assert drained_empty is True
    assert events == []

    # Case 4 (Round-6 R2-1): Exited (zombie) leader identity in Linux `/proc`:
    # 4a. Conflicting zombie leader (starttime=9999 vs 1000) + live subgroup member 424299 ->
    # MUST veto initial drain signalling (ZERO signals) and return False!
    events.clear()
    z_leader = fake_proc / "424242"
    z_leader.mkdir()
    stat_z_conflict = ["Z", "1", "424242", "424242"] + ["0"] * 15 + ["9999"]
    (z_leader / "stat").write_text("424242 (replaced-z) " + " ".join(stat_z_conflict) + "\n", encoding="utf-8")
    live_sub = fake_proc / "424299"
    live_sub.mkdir()
    stat_live_sub = ["S", "1", "424299", "424242"] + ["0"] * 15 + ["10010"]
    (live_sub / "stat").write_text("424299 (sub-worker) " + " ".join(stat_live_sub) + "\n", encoding="utf-8")

    drained_z_conflict = remote_setup._drain_session(
        424242,
        424242,
        p1,
        grace_sec=0.05,
        drain_timeout_sec=0.1,
        proc_root=str(fake_proc),
        allow_blind_killpg=True,
        require_proven_ownership=False,
        child_start_time=1000,
    )
    assert drained_z_conflict is False
    assert events == [], f"conflicting zombie leader must veto signalling its live children: {events}"

    # 4b. Original zombie leader (starttime=1000) + live subgroup member 424299 ->
    # signals ONLY live subgroup {424299} (NEVER zombie leader 424242) and drains once child exits!
    events.clear()
    stat_z_orig = ["Z", "1", "424242", "424242"] + ["0"] * 15 + ["1000"]
    (z_leader / "stat").write_text("424242 (orig-z) " + " ".join(stat_z_orig) + "\n", encoding="utf-8")

    def _kill_removes_sub(pid, sig):
        events.append(("kill", pid, sig))
        if pid == 424299 and live_sub.exists():
            shutil.rmtree(live_sub)

    monkeypatch.setattr(os, "kill", _kill_removes_sub)
    drained_z_orig = remote_setup._drain_session(
        424242,
        424242,
        p1,
        grace_sec=0.2,
        drain_timeout_sec=0.2,
        proc_root=str(fake_proc),
        allow_blind_killpg=True,
        require_proven_ownership=False,
        child_start_time=1000,
    )
    assert drained_z_orig is True
    assert ("kill", 424299, signal.SIGTERM) in events
    assert ("killpg", 424299, signal.SIGTERM) in events
    assert all(target != 424242 for _kind, target, _sig in events), f"zombie leader must never be signalled: {events}"

    # 4c. Zombie-only session (no live members remaining) -> drains normally (True) with ZERO signals!
    events.clear()
    drained_z_only = remote_setup._drain_session(
        424242,
        424242,
        p1,
        grace_sec=0.05,
        drain_timeout_sec=0.1,
        proc_root=str(fake_proc),
        allow_blind_killpg=True,
        require_proven_ownership=False,
        child_start_time=1000,
    )
    assert drained_z_only is True
    assert events == []


def test_phase_b_pins_work_root_handles_root_anchor_and_refuses_locks_and_drift_on_volume_change(
    tmp_path, monkeypatch
):
    """R4/R2-4:
    1. Top-level missing path whose observed `anchor_path == '/'` passes its own expectations (no '//' bug).
    2. Volume identity change right after Phase B's initial check refuses BEFORE creating `locks/env` or `locks/device-*`.
    3. Volume identity change as locked preflight returns on a ready drift stack refuses certification
       without writing `building` or new `ready`.
    """
    # 1. Missing top-level path with anchor_path == "/" MUST pass its own `_verify_expected_mount`!
    missing_top = "/c2kernel-nonexistent-top-level-anchor-check"
    assert not os.path.exists(missing_top)
    top_disk = remote_setup._disk_stats_for_path(missing_top)
    assert top_disk["anchor_path"] == "/"
    remote_setup._verify_expected_mount(
        missing_top,
        expected_mountpoint=top_disk["mountpoint"],
        expected_fstype=top_disk["fstype"],
        expected_mount_dev=top_disk["mount_dev"],
        expected_mount_ino=top_disk["mount_ino"],
        expected_anchor_path=top_disk["anchor_path"],
        expected_anchor_dev=top_disk["anchor_dev"],
        expected_anchor_ino=top_disk["anchor_ino"],
    )

    # 2. Simulated mount change immediately after Phase B's initial check -> refuses with ZERO locks created!
    work_a = tmp_path / "work_no_locks"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    remote_setup._adopt_work_root(str(work_a), "20261204T120000Z-00000008")
    disk_a = remote_setup._disk_stats_for_path(str(work_a))

    real_verify = remote_setup._verify_expected_mount
    calls_a = [0]

    def _flip_after_first_check(path, **kwargs):
        calls_a[0] += 1
        if calls_a[0] >= 2:
            raise ValueError("simulated mount identity change before lock acquisition")
        return real_verify(path, **kwargs)

    monkeypatch.setattr(remote_setup, "_verify_expected_mount", _flip_after_first_check)
    p_a = _make_apply_payload(work_a, uv_meta, py_meta, whl, request_id="20261204T120000Z-0000001e")
    p_a.update(
        {
            "expected_mountpoint": disk_a["mountpoint"],
            "expected_fstype": disk_a["fstype"],
            "expected_mount_dev": disk_a["mount_dev"],
            "expected_mount_ino": disk_a["mount_ino"],
            "expected_anchor_path": disk_a["anchor_path"],
            "expected_anchor_dev": disk_a["anchor_dev"],
            "expected_anchor_ino": disk_a["anchor_ino"],
        }
    )
    res_a = remote_setup._cmd_apply(p_a)
    monkeypatch.undo()
    assert res_a["status"] == "failed" and res_a["reason"] == "invalid_work_root"
    assert not (work_a / "locks" / "env").exists()
    assert not (work_a / "locks" / "device-3").exists()

    # 3. Simulated mount change right as locked preflight returns on a ready stack with drift ->
    # refuses certification, leaves prior `ready` state untouched (NO `building` or new `ready` published)!
    work_b = tmp_path / "work_drift_swap"
    remote_setup._adopt_work_root(str(work_b), "20261204T120000Z-00000009")
    _seed_remote_blob(work_b, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_b, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_b, whl["_path"], whl["sha256"])
    r_init = remote_setup._cmd_apply(_make_apply_payload(work_b, uv_meta, py_meta, whl, request_id="20261204T120000Z-0000001b"))
    assert r_init["status"] == "ok"
    state_path = work_b / "envs" / "demo-stack" / "state.json"
    before_bytes = state_path.read_bytes()
    disk_b = remote_setup._disk_stats_for_path(str(work_b))

    swapped = [False]
    real_preflight = remote_setup._run_preflight_script

    def _preflight_then_swap(*args, **kwargs):
        res = real_preflight(*args, **kwargs)
        swapped[0] = True
        return res

    def _verify_detecting_swap(path, **kwargs):
        if swapped[0]:
            raise ValueError("simulated mount identity change as locked preflight returned")
        return real_verify(path, **kwargs)

    monkeypatch.setattr(remote_setup, "_run_preflight_script", _preflight_then_swap)
    monkeypatch.setattr(remote_setup, "_verify_expected_mount", _verify_detecting_swap)
    p_drift = _make_apply_payload(
        work_b,
        uv_meta,
        py_meta,
        whl,
        request_id="20261204T120000Z-00000012",
        preflight_script=_ok_preflight_script(facts_extra=", 'driver': '27.5'"),
    )
    p_drift.update(
        {
            "expected_mountpoint": disk_b["mountpoint"],
            "expected_fstype": disk_b["fstype"],
            "expected_mount_dev": disk_b["mount_dev"],
            "expected_mount_ino": disk_b["mount_ino"],
            "expected_anchor_path": disk_b["anchor_path"],
            "expected_anchor_dev": disk_b["anchor_dev"],
            "expected_anchor_ino": disk_b["anchor_ino"],
        }
    )
    res_drift = remote_setup._cmd_apply(p_drift)
    monkeypatch.undo()
    assert res_drift["status"] == "failed"
    assert res_drift["persisted_state_status"] == "ready"
    assert state_path.read_bytes() == before_bytes

    # 4. Round-5 R2-4: real filesystem rename of pinned work_root at the end of `_ensure_uv_runtime`,
    # putting a brand-new EMPTY directory at the old pathname -> replacement stays 100% empty (NO `python/`!),
    # original state stays blocking `building`, and reply reports `cleanup_error`!
    work_c = tmp_path / "work_uv_py_handoff"
    work_c_orig = tmp_path / "work_uv_py_handoff_original"
    remote_setup._adopt_work_root(str(work_c), "20261204T120000Z-00000035")
    _seed_remote_blob(work_c, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_c, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_c, whl["_path"], whl["sha256"])
    disk_c = remote_setup._disk_stats_for_path(str(work_c))

    real_ensure_uv = remote_setup._ensure_uv_runtime

    def _uv_then_replace_root(wr, meta, **kwargs):
        uv_bin = real_ensure_uv(wr, meta, **kwargs)
        os.rename(str(work_c), str(work_c_orig))
        os.mkdir(str(work_c), 0o700)
        return uv_bin

    monkeypatch.setattr(remote_setup, "_ensure_uv_runtime", _uv_then_replace_root)
    p_c = _make_apply_payload(work_c, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000036")
    p_c.update(
        {
            "expected_mountpoint": disk_c["mountpoint"],
            "expected_fstype": disk_c["fstype"],
            "expected_mount_dev": disk_c["mount_dev"],
            "expected_mount_ino": disk_c["mount_ino"],
            "expected_anchor_path": disk_c["anchor_path"],
            "expected_anchor_dev": disk_c["anchor_dev"],
            "expected_anchor_ino": disk_c["anchor_ino"],
        }
    )
    res_c = remote_setup._cmd_apply(p_c)
    monkeypatch.undo()
    assert res_c["status"] == "failed"
    assert res_c["persisted_state_status"] == "building"
    assert res_c.get("cleanup_error"), f"expected cleanup_error on root replacement: {res_c}"
    assert list(work_c.iterdir()) == [], f"replacement root must stay 100% empty, got: {list(work_c.iterdir())}"
    orig_state = json.loads((work_c_orig / "envs" / "demo-stack" / "state.json").read_text(encoding="utf-8"))
    assert orig_state["status"] == "building"

    # 5. Round-6 R2-4: real filesystem rename/replacement of pinned work_root RIGHT AS `_safe_extract_tar_gz` begins ->
    # FD-anchored extractor writes strictly into pinned stage_fd, rollback cleans pinned py_root_fd,
    # replacement directory stays 100% empty throughout (NO `python/.stage-python-.../`!),
    # original state stays `building`, and reply reports `cleanup_error`!
    work_d = tmp_path / "work_extract_swap"
    work_d_orig = tmp_path / "work_extract_swap_original"
    remote_setup._adopt_work_root(str(work_d), "20261204T120000Z-00000037")
    _seed_remote_blob(work_d, uv_whl, uv_meta["sha256"])
    _seed_remote_blob(work_d, py_tar, py_meta["sha256"])
    _seed_remote_blob(work_d, whl["_path"], whl["sha256"])
    disk_d = remote_setup._disk_stats_for_path(str(work_d))

    real_extract = remote_setup._safe_extract_tar_gz
    saw_empty_after_extract = []

    def _swap_root_then_extract(*args, **kwargs):
        os.rename(str(work_d), str(work_d_orig))
        os.mkdir(str(work_d), 0o700)
        res = real_extract(*args, **kwargs)
        saw_empty_after_extract.append(list(work_d.iterdir()))
        return res

    monkeypatch.setattr(remote_setup, "_safe_extract_tar_gz", _swap_root_then_extract)
    p_d = _make_apply_payload(work_d, uv_meta, py_meta, whl, request_id="20261204T120000Z-00000038")
    p_d.update(
        {
            "expected_mountpoint": disk_d["mountpoint"],
            "expected_fstype": disk_d["fstype"],
            "expected_mount_dev": disk_d["mount_dev"],
            "expected_mount_ino": disk_d["mount_ino"],
            "expected_anchor_path": disk_d["anchor_path"],
            "expected_anchor_dev": disk_d["anchor_dev"],
            "expected_anchor_ino": disk_d["anchor_ino"],
        }
    )
    res_d = remote_setup._cmd_apply(p_d)
    monkeypatch.undo()
    assert res_d["status"] == "failed"
    assert res_d["persisted_state_status"] == "building"
    assert res_d.get("cleanup_error"), f"expected cleanup_error on extraction root replacement: {res_d}"
    assert saw_empty_after_extract == [[]], f"replacement root was written during extraction: {saw_empty_after_extract}"
    assert list(work_d.iterdir()) == [], f"replacement root must stay 100% empty after rollback, got: {list(work_d.iterdir())}"
    orig_state_d = json.loads((work_d_orig / "envs" / "demo-stack" / "state.json").read_text(encoding="utf-8"))
    assert orig_state_d["status"] == "building"
    assert not list((work_d_orig / "python").glob(".stage-python-*")), "original stage dir should be rolled back via pinned fd"


def test_volume_identity_change_and_mid_adopt_swap_leave_zero_residue(tmp_path, monkeypatch):
    """R3/R2-4: Replacement volume with identical mountpoint/fstype (different st_dev/st_ino)
    is refused across adopt, receive-blob, and apply; a mid-adopt dir_fd failure creates NO empty directory.
    """
    parent_dir = tmp_path / "data_mount"
    parent_dir.mkdir(mode=0o700)
    work_root = parent_dir / "c2kernel-work"
    disk = remote_setup._disk_stats_for_path(str(work_root))

    # 1. Replacement volume with IDENTICAL mountpoint & fstype but different mount_dev / anchor_dev -> refused!
    with pytest.raises(ValueError, match="device changed"):
        remote_setup._adopt_work_root(
            str(work_root),
            "20261204T120000Z-00000022",
            expected_mountpoint=disk["mountpoint"],
            expected_fstype=disk["fstype"],
            expected_mount_dev=disk["mount_dev"] + 1,
            expected_mount_ino=disk["mount_ino"],
            expected_anchor_path=disk["anchor_path"],
            expected_anchor_dev=disk["anchor_dev"] + 1,
            expected_anchor_ino=disk["anchor_ino"],
        )
    assert not work_root.exists(), "adopt must not create work_root when replacement volume is detected"

    # 2. Fault-injection: initial path-based verify (dir_fd=None) succeeds, dir_fd verify fails -> ZERO residue!
    real_verify = remote_setup._verify_expected_mount
    seen_calls = []

    def _fail_on_dir_fd(path, **kwargs):
        seen_calls.append(kwargs.get("dir_fd") is not None)
        if kwargs.get("dir_fd") is not None:
            raise ValueError("injected volume change on anchor dir_fd")
        return real_verify(path, **kwargs)

    monkeypatch.setattr(remote_setup, "_verify_expected_mount", _fail_on_dir_fd)
    with pytest.raises(ValueError, match="injected volume change on anchor dir_fd"):
        remote_setup._adopt_work_root(
            str(work_root),
            "20261204T120000Z-0000001d",
            expected_mountpoint=disk["mountpoint"],
            expected_fstype=disk["fstype"],
            expected_mount_dev=disk["mount_dev"],
            expected_mount_ino=disk["mount_ino"],
            expected_anchor_path=disk["anchor_path"],
            expected_anchor_dev=disk["anchor_dev"],
            expected_anchor_ino=disk["anchor_ino"],
        )
    monkeypatch.undo()
    assert True in seen_calls
    assert not work_root.exists(), "mid-adopt anchor fd verification failure left empty work_root residue!"

    # 3. Valid adopt succeeds, then receive-blob refuses a replacement volume (same mountpoint/fstype, wrong dev)!
    remote_setup._adopt_work_root(
        str(work_root),
        "20261204T120000Z-00000019",
        expected_mountpoint=disk["mountpoint"],
        expected_fstype=disk["fstype"],
        expected_mount_dev=disk["mount_dev"],
        expected_mount_ino=disk["mount_ino"],
        expected_anchor_path=disk["anchor_path"],
        expected_anchor_dev=disk["anchor_dev"],
        expected_anchor_ino=disk["anchor_ino"],
    )
    shutil.rmtree(work_root / "wheels")
    blob = b"sample-wheel-bytes"
    digest = hashlib.sha256(blob).hexdigest()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(blob)))
    res_rx = remote_setup._cmd_receive_blob(
        str(work_root),
        digest,
        len(blob),
        expected_mountpoint=disk["mountpoint"],
        expected_fstype=disk["fstype"],
        expected_mount_dev=disk["mount_dev"] + 7,
        expected_mount_ino=disk["mount_ino"],
        expected_anchor_path=disk["anchor_path"],
        expected_anchor_dev=disk["anchor_dev"] + 7,
        expected_anchor_ino=disk["anchor_ino"],
    )
    assert res_rx["ok"] is False and res_rx["reason"] == "invalid_cache_dir"
    assert not (work_root / "wheels").exists(), "receive-blob must not create wheels/ before volume verification"
