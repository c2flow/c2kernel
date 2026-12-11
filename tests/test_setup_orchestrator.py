"""End-to-end lab orchestrator tests (`setup.py` + `cli.py`) via a local fake `ssh` shim (zero network)."""

import hashlib
import http.client
import importlib.util
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.request

import pytest

from c2kernel import cli, profiles, setup

_HELPER_SPEC = importlib.util.spec_from_file_location(
    "_remote_setup_test_helpers", pathlib.Path(__file__).resolve().parent / "test_remote_setup_and_locks.py"
)
_HELPERS = importlib.util.module_from_spec(_HELPER_SPEC)
_HELPER_SPEC.loader.exec_module(_HELPERS)
_build_fake_bootstrap_artifacts = _HELPERS._build_fake_bootstrap_artifacts
_build_pure_python_wheel = _HELPERS._build_pure_python_wheel
_ok_preflight_script = _HELPERS._ok_preflight_script
_ok_smoke_script = _HELPERS._ok_smoke_script


def _create_fake_ssh_shim(tmp_path: pathlib.Path, *, behavior_file: pathlib.Path | None = None) -> pathlib.Path:
    """Create a local executable fake `ssh` that strips SSH flags and executes the remote `sh` command locally."""
    shim = tmp_path / "fake_ssh.py"
    code = f"""#!{sys.executable}
import json, os, pathlib, subprocess, sys

argv = sys.argv[1:]
if argv == ["-V"]:
    sys.stderr.write("OpenSSH_9.0p1, LibreSSL 3.3.6\\n")
    sys.exit(0)
# Skip ssh options until `--`
try:
    idx = argv.index("--")
except ValueError:
    sys.exit(255)
rest = argv[idx + 1:]
# rest[0] is destination, rest[1:] is remote command string
remote_cmd = " ".join(rest[1:])

behavior_path = {str(behavior_file) if behavior_file else None!r}
if behavior_path and pathlib.Path(behavior_path).is_file():
    cfg = json.loads(pathlib.Path(behavior_path).read_text())
    if cfg.get("drop_apply") and "--mode apply" in remote_cmd:
        # Echo synthetic password on stderr to test bounded scrubbing even on lost reply!
        secret = os.environ.get("C2KERNEL_SSH_PASSWORD", "")
        sys.stderr.write("ssh connection dropped with leaked secret: " + secret + "\\n")
        sys.exit(255)
    if cfg.get("stall_without_reading") and "--mode inspect" in remote_cmd:
        import time
        time.sleep(15)
        sys.exit(0)
    if cfg.get("custom_apply_reply") is not None and "--mode apply" in remote_cmd:
        sys.stdin.read()
        print(json.dumps(cfg["custom_apply_reply"]))
        sys.exit(int(cfg.get("custom_apply_rc", 0)))
    if cfg.get("spoof_inspect_mountpoint") and "--mode inspect" in remote_cmd:
        proc = subprocess.run(["/bin/sh", "-c", remote_cmd], stdin=sys.stdin.buffer, capture_output=True)
        if proc.returncode == 0:
            data = json.loads(proc.stdout.decode("utf-8"))
            data["disk"]["mountpoint"] = cfg["spoof_inspect_mountpoint"]
            sys.stdout.write(json.dumps(data) + "\\n")
            sys.exit(0)
        sys.stderr.buffer.write(proc.stderr)
        sys.exit(proc.returncode)
    if cfg.get("spoof_inspect_mount_dev_delta") and "--mode inspect" in remote_cmd:
        proc = subprocess.run(["/bin/sh", "-c", remote_cmd], stdin=sys.stdin.buffer, capture_output=True)
        if proc.returncode == 0:
            data = json.loads(proc.stdout.decode("utf-8"))
            delta = int(cfg["spoof_inspect_mount_dev_delta"])
            data["disk"]["mount_dev"] = int(data["disk"]["mount_dev"]) + delta
            data["disk"]["anchor_dev"] = int(data["disk"]["anchor_dev"]) + delta
            sys.stdout.write(json.dumps(data) + "\\n")
            sys.exit(0)
        sys.stderr.buffer.write(proc.stderr)
        sys.exit(proc.returncode)
    if cfg.get("custom_apply_echo_request_id") is not None and "--mode apply" in remote_cmd:
        payload = json.loads(sys.stdin.read())
        reply = dict(cfg["custom_apply_echo_request_id"])
        reply["request_id"] = payload["request_id"]
        print(json.dumps(reply))
        sys.exit(int(cfg.get("custom_apply_rc", 0)))
    if cfg.get("custom_inspect_reply") is not None and "--mode inspect" in remote_cmd:
        sys.stdin.read()
        print(json.dumps(cfg["custom_inspect_reply"]))
        sys.exit(0)
    if cfg.get("hold_drain_unconfirmed") and "--mode apply" in remote_cmd:
        payload = json.loads(sys.stdin.read())
        req_id = payload["request_id"]
        print(json.dumps({{
            "status": "failed",
            "reason": "drain_unconfirmed",
            "drain_unconfirmed": True,
            "request_id": req_id,
            "persisted_state_status": "building",
            "error": "cleanup unconfirmed",
        }}), flush=True)
        import time
        time.sleep(30)
        sys.exit(1)
    if cfg.get("replace_before_apply") and "--mode apply" in remote_cmd:
        marker = pathlib.Path(cfg["replace_before_apply"])
        if marker.is_file():
            # Mutate remote state.json to recipe B and remove cached recipe A wheel BEFORE apply runs!
            work_root = pathlib.Path(cfg["work_root"])
            state_file = work_root / "envs" / "demo-stack" / "state.json"
            data = json.loads(state_file.read_text())
            data["recipe_sha256"] = "b" * 64
            state_file.write_text(json.dumps(data))
            blob = work_root / "wheels" / "sha256" / cfg["remove_blob"]
            if blob.exists():
                blob.unlink()
            marker.unlink()

# Inject password noise into stderr to verify scrubber removes it on every path.
secret = os.environ.get("C2KERNEL_SSH_PASSWORD", "")
if secret and "--mode inspect" in remote_cmd:
    sys.stderr.write("debug-banner:" + secret + "\\n")

proc = subprocess.run(["/bin/sh", "-c", remote_cmd], stdin=sys.stdin.buffer, stdout=sys.stdout.buffer, stderr=sys.stderr.buffer)
sys.exit(proc.returncode)
"""
    shim.write_text(code, encoding="utf-8")
    shim.chmod(0o755)
    return shim


def _make_profile_identity(
    tmp_path: pathlib.Path,
    uv_meta: dict,
    py_meta: dict,
    whl: dict,
    *,
    preflight=None,
    smoke=None,
    report_schema_keys=(),
):
    pdir = tmp_path / "profile_res"
    pdir.mkdir(parents=True, exist_ok=True)
    clean_w = {k: v for k, v in whl.items() if not k.startswith("_")}
    (pdir / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (pdir / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (pdir / "install-plan.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "target": {"os": "linux", "arch": "aarch64", "python": "3.12", "glibc": "2.28"},
                "wheels": [clean_w],
            }
        ),
        encoding="utf-8",
    )
    (pdir / "activate_prelude.sh").write_text("export DEMO_SDK=1\n", encoding="utf-8")
    (pdir / "preflight.py").write_text(preflight or _ok_preflight_script(), encoding="utf-8")
    (pdir / "smoke.py").write_text(smoke or _ok_smoke_script(), encoding="utf-8")

    prof = profiles.HostProfile(
        name="demo_chip",
        description="Demo offline profile",
        device_family="demo",
        stack_id="demo-stack",
        target_arch="aarch64",
        pyproject_file=pdir / "pyproject.toml",
        lock_file=pdir / "uv.lock",
        install_plan_file=pdir / "install-plan.json",
        python_build=py_meta["python_build"],
        uv_version=uv_meta["version"],
        activate_prelude_file=pdir / "activate_prelude.sh",
        preflight_script_file=pdir / "preflight.py",
        smoke_script_file=pdir / "smoke.py",
        report_schema_keys=report_schema_keys,
    )
    uv_art = profiles.BootstrapUvArtifact(**uv_meta)
    py_art = profiles.BootstrapPythonArtifact(**py_meta)
    return profiles.resolve_profile_identity(
        prof,
        uv_trust_table={(uv_art.version, uv_art.arch): uv_art},
        python_trust_table={(py_art.python_build, py_art.arch): py_art},
    )


def _setup_lab(tmp_path: pathlib.Path, work_root: pathlib.Path, password: str = "SuperSecret!99") -> pathlib.Path:
    lab = tmp_path / ".c2kernel"
    lab.mkdir(mode=0o700)
    hosts_file = lab / "hosts.toml"
    hosts_file.write_text(
        f'[hosts.demo-box]\naddress = "192.0.2.10"\nuser = "tester"\npassword = "{password}"\n'
        f'devices = [3]\nprofile = "demo_chip"\nwork_root = "{work_root}"\n',
        encoding="utf-8",
    )
    hosts_file.chmod(0o600)
    return lab


def test_check_only_zero_remote_writes_and_full_offline_setup_with_redaction(tmp_path):
    work_root = tmp_path / "remote_root"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    identity = _make_profile_identity(tmp_path, uv_meta, py_meta, whl)
    secret = "SuperSecret!99"
    lab = _setup_lab(tmp_path, work_root, password=secret)
    ssh_shim = _create_fake_ssh_shim(tmp_path)

    sources = {
        uv_meta["url"]: uv_whl,
        py_meta["url"]: py_tar,
        whl["url"]: whl["_path"],
    }

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    # 1. --check-only on missing work_root -> zero remote writes!
    chk1 = setup.setup_host(
        "demo-box",
        lab_dir=lab,
        check_only=True,
        ssh_executable=str(ssh_shim),
        profile_identity=identity,
    )
    assert chk1["preflight_ok"] is True
    assert chk1["verified_ready_matches"] is False
    assert chk1["state_request_id"] is None
    assert not work_root.exists()

    # 2. Full offline cold setup (downloads into lab cache -> streams via ssh -T -> installs -> smokes -> 0600 report)
    announced = []
    res1 = setup.setup_host(
        "demo-box",
        lab_dir=lab,
        on_start=announced.append,
        downloader=_fake_download,
        ssh_executable=str(ssh_shim),
        profile_identity=identity,
    )
    assert res1["status"] == "ok", res1
    assert len(announced) == 1 and announced[0] == res1["request_id"]
    assert len(res1["uploaded"]) == 3
    report_path = pathlib.Path(res1["report_path"])
    assert report_path.is_file()
    assert stat.S_IMODE(os.lstat(report_path).st_mode) == 0o600
    assert secret not in report_path.read_text(encoding="utf-8")

    # 3. --check-only now proves ready AND matches request_id!
    chk2 = setup.setup_host(
        "demo-box",
        lab_dir=lab,
        check_only=True,
        ssh_executable=str(ssh_shim),
        profile_identity=identity,
    )
    assert chk2["preflight_ok"] is True
    assert chk2["verified_ready_matches"] is True
    assert chk2["state_request_id"] == res1["request_id"]

    # 4. Second setup hits authoritative locked reused with ZERO uploads and distinct report file!
    res2 = setup.setup_host(
        "demo-box",
        lab_dir=lab,
        downloader=_fake_download,
        ssh_executable=str(ssh_shim),
        profile_identity=identity,
    )
    assert res2["status"] == "reused"
    assert res2["uploaded"] == []
    assert res2["observed_ready_request_id"] == res1["request_id"]
    assert res2["request_id"] != res1["request_id"]
    assert res2["report_path"] != res1["report_path"]


def test_two_request_interleaving_stale_phase_a_skip_recovers_via_needs_upload(tmp_path):
    """Request A sees recipe A ready in Phase A and skips upload; before Phase B, stack is mutated to recipe B
    and cached A wheel is absent -> Phase B returns `needs_upload` without mutating B -> A uploads missing A wheel
    and succeeds on retry!
    """
    work_root = tmp_path / "remote_root"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    identity = _make_profile_identity(tmp_path, uv_meta, py_meta, whl)
    lab = _setup_lab(tmp_path, work_root)
    sources = {uv_meta["url"]: uv_whl, py_meta["url"]: py_tar, whl["url"]: whl["_path"]}

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    behavior_file = tmp_path / "behavior.json"
    ssh_shim = _create_fake_ssh_shim(tmp_path, behavior_file=behavior_file)

    # First install recipe A cleanly.
    r1 = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert r1["status"] == "ok"

    # Trigger interleaving: Phase A sees A ready (skips upload), then shim flips state to B & deletes A wheel before Phase B!
    trigger = tmp_path / "trigger_once"
    trigger.write_text("1")
    behavior_file.write_text(
        json.dumps(
            {
                "replace_before_apply": str(trigger),
                "work_root": str(work_root),
                "remove_blob": whl["sha256"],
            }
        )
    )

    r2 = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert r2["status"] == "ok", r2
    assert any(item["digest"] == whl["sha256"] for item in r2["uploaded"])
    assert json.loads((work_root / "envs" / "demo-stack" / "state.json").read_text())["recipe_sha256"] == identity.recipe_sha256


def test_lost_phase_b_reply_unknown_and_report_write_failed_preserves_remote_ready(tmp_path):
    work_root = tmp_path / "remote_root"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    identity = _make_profile_identity(tmp_path, uv_meta, py_meta, whl)
    secret = "TopSecret#42"
    lab = _setup_lab(tmp_path, work_root, password=secret)
    sources = {uv_meta["url"]: uv_whl, py_meta["url"]: py_tar, whl["url"]: whl["_path"]}

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    behavior_file = tmp_path / "behavior.json"
    behavior_file.write_text(json.dumps({"drop_apply": True}))
    ssh_shim = _create_fake_ssh_shim(tmp_path, behavior_file=behavior_file)

    # 1. Dropped Phase B reply -> status="unknown", password scrubbed!
    res_unk = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert res_unk["status"] == "unknown"
    assert secret not in json.dumps(res_unk)

    # 2. Remote succeeds, but local report dir is a symlink -> `report_write_failed` while remote stays ready!
    behavior_file.unlink()
    reports_dir = lab / "state" / "host-setup"
    for f in reports_dir.glob("*"):
        f.unlink()
    reports_dir.rmdir()
    os.symlink(tmp_path, reports_dir)

    res_rwf = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert res_rwf["status"] == "report_write_failed"
    assert res_rwf["remote_status"] == "ok"
    assert json.loads((work_root / "envs" / "demo-stack" / "state.json").read_text())["status"] == "ready"


@pytest.mark.parametrize("short_secret", ["ok", "a", "ready", "idle"])
def test_short_password_never_corrupts_setup_contract_and_zero_home_writes(tmp_path, monkeypatch, short_secret):
    work_root = tmp_path / "remote_root"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    identity = _make_profile_identity(tmp_path, uv_meta, py_meta, whl)
    lab = _setup_lab(tmp_path, work_root, password=short_secret)
    ssh_shim = _create_fake_ssh_shim(tmp_path)
    sources = {uv_meta["url"]: uv_whl, py_meta["url"]: py_tar, whl["url"]: whl["_path"]}

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    empty_home = tmp_path / "ro_home"
    empty_home.mkdir(mode=0o500)
    monkeypatch.setenv("HOME", str(empty_home))
    try:
        res = setup.setup_host(
            "demo-box",
            lab_dir=lab,
            downloader=_fake_download,
            ssh_executable=str(ssh_shim),
            profile_identity=identity,
        )
        assert res["status"] == "ok", res
        assert res["persisted_state_status"] == "ready"
        # Nested structured enums MUST remain intact even when password == 'ready' or 'idle'!
        assert res["state"]["status"] == "ready"
        assert res["preflight"]["occupancy"] == "idle"
        assert list(empty_home.iterdir()) == []
    finally:
        empty_home.chmod(0o700)


def test_drift_and_abandoned_building_with_empty_mirror_make_zero_downloads(tmp_path):
    """I1: Same-recipe host drift and abandoned `building` route directly to Phase B without
    downloading missing blobs, and `--check-only` skips hashing cached blobs.
    """
    work_root = tmp_path / "remote_root"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    id_v1 = _make_profile_identity(tmp_path / "p1", uv_meta, py_meta, whl)
    lab = _setup_lab(tmp_path, work_root)
    ssh_shim = _create_fake_ssh_shim(tmp_path)
    sources = {uv_meta["url"]: uv_whl, py_meta["url"]: py_tar, whl["url"]: whl["_path"]}

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    # 1. Cold install -> ready
    r1 = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=id_v1
    )
    assert r1["status"] == "ok"

    # Evict BOTH lab mirror and remote wheels/sha256/!
    for d in (lab / "cache" / "wheels-mirror" / "sha256", work_root / "wheels" / "sha256"):
        for f in d.iterdir():
            f.unlink()

    # Mutate preflight host facts on remote (same recipe_sha256 -> drift!) by changing state.json verified_host_facts
    state_file = work_root / "envs" / "demo-stack" / "state.json"
    st_data = json.loads(state_file.read_text(encoding="utf-8"))
    st_data["verified_host_facts"] = {"arch": "aarch64", "cann": "9.1.0"}
    state_file.write_text(json.dumps(st_data), encoding="utf-8")

    dl_calls = []

    def _forbid_download(url: str, dest: pathlib.Path) -> None:
        dl_calls.append(url)
        raise AssertionError("downloader must NOT be called during same-recipe drift or abandoned building!")

    # 2. Drift re-smoke MUST succeed with ZERO downloads and ZERO uploads!
    r_drift = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_forbid_download, ssh_executable=str(ssh_shim), profile_identity=id_v1
    )
    assert r_drift["status"] == "ok", r_drift
    assert r_drift["reason"] == "reverified_after_drift"
    assert r_drift["uploaded"] == []
    assert dl_calls == []

    # 3. Abandoned `building` with empty mirror -> authoritative refusal with ZERO downloads!
    abandoned = {
        "schema_version": 1,
        "status": "building",
        "stack_id": "demo-stack",
        "stack_version": "0.1.0",
        "recipe_sha256": id_v1.recipe_sha256,
        "lock_sha256": id_v1.lock_sha256,
        "request_id": "20261204T120000Z-aaaa0001",
        "supervisor_pid": 99999,
        "boot_id": "boot-1",
        "updated_at": "2026-12-03T00:00:00Z",
    }
    state_file.write_text(json.dumps(abandoned), encoding="utf-8")
    r_ab = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_forbid_download, ssh_executable=str(ssh_shim), profile_identity=id_v1
    )
    assert r_ab["status"] == "failed"
    assert r_ab["reason"] == "abandoned_building_requires_operator_recovery"
    assert dl_calls == []


def test_stalled_ssh_reader_and_bounded_streaming_download_enforce_deadline(tmp_path, monkeypatch):
    """I3: Large stdin payload against a stalled SSH reader and oversize/slow streaming downloads respect deadline."""
    work_root = tmp_path / "remote_root"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    # Pad preflight script to >200 KB so synchronous stdin write would block OS pipe buffer (~64 KB)!
    big_preflight = _ok_preflight_script() + ("\n# " + "x" * 200000 + "\n")
    identity = _make_profile_identity(tmp_path, uv_meta, py_meta, whl, preflight=big_preflight)
    lab = _setup_lab(tmp_path, work_root)

    behavior_file = tmp_path / "behavior.json"
    behavior_file.write_text(json.dumps({"stall_without_reading": True}))
    ssh_shim = _create_fake_ssh_shim(tmp_path, behavior_file=behavior_file)

    t0 = time.monotonic()
    res = setup.setup_host(
        "demo-box",
        lab_dir=lab,
        timeout=2,
        ssh_executable=str(ssh_shim),
        profile_identity=identity,
    )
    elapsed = time.monotonic() - t0
    assert res["status"] == "failed"
    assert res["reason"] == "inspect_timeout"
    assert elapsed < 5.0, f"stalled SSH reader blocked past deadline ({elapsed:.2f}s)"

    # Real socketpair + real HTTPConnection/HTTPResponse parser tests (zero fake urlopen!):
    def _run_socketpair_http(server_fn):
        s_client, s_server = socket.socketpair()

        def _serve():
            try:
                s_server.settimeout(2.0)
                # Read HTTP request headers before responding
                req_buf = b""
                while b"\r\n\r\n" not in req_buf:
                    chunk = s_server.recv(4096)
                    if not chunk:
                        break
                    req_buf += chunk
                server_fn(s_server)
            except OSError:
                pass
            finally:
                s_server.close()

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        return s_client, th

    # 1. Oversize HTTP body aborted cleanly
    s_cli1, th1 = _run_socketpair_http(
        lambda s: s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 180\r\n\r\n" + b"A" * 180)
    )
    monkeypatch.setattr(setup, "_create_deadline_connection", lambda addr, dl, src=None: s_cli1)
    try:
        with pytest.raises(ValueError, match="exceeded declared size limit"):
            setup._default_download_to_file(
                "http://example.invalid/oversize",
                tmp_path / "over.bin",
                expected_size=100,
                deadline=time.monotonic() + 5.0,
            )
    finally:
        th1.join(timeout=2.0)

    # 2. Trickling HTTP HEADERS (2 bytes every 0.08s on a 0.18s budget) via ensure_lab_cached_artifact:
    # MUST abort promptly near 0.18s AND publish ZERO cache file or .tmp residue!
    hdr_bytes = b"HTTP/1.1 200 OK\r\nX-A: 123456\r\nX-B: 789012\r\nContent-Length: 12\r\n\r\nhello world!"

    def _drip_headers(s):
        for i in range(0, len(hdr_bytes), 2):
            time.sleep(0.08)
            s.sendall(hdr_bytes[i : i + 2])

    s_cli2, th2 = _run_socketpair_http(_drip_headers)
    monkeypatch.setattr(setup, "_create_deadline_connection", lambda addr, dl, src=None: s_cli2)
    cache_dir = lab / "cache" / "wheels-mirror" / "sha256"
    try:
        t_hdr = time.monotonic()
        with pytest.raises(TimeoutError):
            setup.ensure_lab_cached_artifact(
                lab,
                {
                    "kind": "wheel",
                    "filename": "drip-hdr.whl",
                    "url": "http://example.invalid/drip-hdr",
                    "sha256": "c" * 64,
                    "size": 12,
                },
                deadline=time.monotonic() + 0.18,
            )
        hdr_elapsed = time.monotonic() - t_hdr
        assert hdr_elapsed < 0.40, f"HTTP header drip exceeded absolute deadline ({hdr_elapsed:.3f}s)"
        assert list(cache_dir.iterdir()) == [], f"header-timeout download published cache residue: {list(cache_dir.iterdir())}"
    finally:
        th2.join(timeout=2.0)

    # 3. Trickling HTTP BODY (fast headers, body dripped 2 bytes every 0.08s on a 0.18s budget)
    def _drip_body(s):
        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n")
        for _ in range(6):
            time.sleep(0.08)
            s.sendall(b"ab")

    s_cli3, th3 = _run_socketpair_http(_drip_body)
    monkeypatch.setattr(setup, "_create_deadline_connection", lambda addr, dl, src=None: s_cli3)
    try:
        t_drip = time.monotonic()
        with pytest.raises(TimeoutError):
            setup._default_download_to_file(
                "http://example.invalid/drip-body",
                tmp_path / "drip.bin",
                expected_size=12,
                deadline=time.monotonic() + 0.18,
            )
        drip_elapsed = time.monotonic() - t_drip
        assert drip_elapsed < 0.40, f"HTTP body drip exceeded absolute deadline ({drip_elapsed:.3f}s)"
    finally:
        th3.join(timeout=2.0)

    # 4. Slow DNS resolver (0.30s) on a 0.08s budget through `ensure_lab_cached_artifact`:
    # MUST abort promptly near 0.08s (never waiting 0.30s!) with ZERO cache residue!
    monkeypatch.undo()
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: (time.sleep(0.30), [])[1],
    )
    t_dns = time.monotonic()
    with pytest.raises(TimeoutError):
        setup.ensure_lab_cached_artifact(
            lab,
            {
                "kind": "wheel",
                "filename": "slow-dns.whl",
                "url": "http://slow-dns.invalid/slow.whl",
                "sha256": "d" * 64,
                "size": 12,
            },
            deadline=time.monotonic() + 0.08,
        )
    dns_elapsed = time.monotonic() - t_dns
    assert dns_elapsed < 0.22, f"DNS resolution exceeded absolute deadline ({dns_elapsed:.3f}s)"
    assert list(cache_dir.iterdir()) == []
    monkeypatch.undo()

    # 5. Multi-address fallback: unreachable first address times out while 90s budget remains,
    # MUST try second reachable address and publish verified artifact into cache!
    good_payload = b"fallback-ok!"
    good_sha = hashlib.sha256(good_payload).hexdigest()
    s_cli4, th4 = _run_socketpair_http(
        lambda s: s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n" + good_payload)
    )
    attempted_addrs = []
    seen_timeouts = []

    class _FallbackSocket:
        def __init__(self, af, stype, proto):
            self._af = af
            self._timeout = None

        def settimeout(self, t):
            self._timeout = t
            seen_timeouts.append(t)

        def connect(self, sa):
            attempted_addrs.append(sa)
            if sa[0] == "2001:db8::1":
                raise socket.timeout("first address unreachable")
            raise AssertionError("unexpected second socket connect")

        def close(self):
            pass

    real_socket_cls = socket.socket

    def _socket_factory(af, stype, proto):
        if not attempted_addrs:
            return _FallbackSocket(af, stype, proto)
        # Wrap second address in a proxy that returns our live socketpair endpoint on connect!
        class _ConnectedSecond:
            def settimeout(self, t):
                seen_timeouts.append(t)
                s_cli4.settimeout(t)

            def connect(self, sa):
                attempted_addrs.append(sa)

            def __getattr__(self, name):
                return getattr(s_cli4, name)

        return _ConnectedSecond()

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", port, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.2", port)),
        ],
    )
    monkeypatch.setattr(socket, "socket", _socket_factory)
    try:
        cached_path = setup.ensure_lab_cached_artifact(
            lab,
            {
                "kind": "wheel",
                "filename": "fallback.whl",
                "url": "http://dual-stack.invalid/fallback.whl",
                "sha256": good_sha,
                "size": len(good_payload),
            },
            deadline=time.monotonic() + 90.0,
        )
        assert cached_path.read_bytes() == good_payload
        assert [a[0] for a in attempted_addrs] == ["2001:db8::1", "192.0.2.2"]
        assert seen_timeouts[0] <= 15.0, f"first-address timeout cap too large: {seen_timeouts[0]}"
    finally:
        monkeypatch.undo()
        th4.join(timeout=2.0)

    # Already-expired deadline during local cache verification raises TimeoutError immediately!
    sample = tmp_path / "cached.bin"
    sample.write_bytes(b"hello")
    with pytest.raises(TimeoutError):
        setup._verify_regular_file_sha_and_size(sample, deadline=time.monotonic() - 1.0)


def test_phase_b_reply_validation_authoritative_local_meta_and_scrubbing(tmp_path, monkeypatch, capsys):
    """I4: Mismatched request_id, invalid status, rc mismatch -> unknown; remote cannot overwrite local metadata;
    leaked password inside unexpected remote fields or reason is scrubbed.
    """
    work_root = tmp_path / "remote_root"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    identity = _make_profile_identity(tmp_path, uv_meta, py_meta, whl)
    secret = "SecretLeak!77"
    lab = _setup_lab(tmp_path, work_root, password=secret)
    sources = {uv_meta["url"]: uv_whl, py_meta["url"]: py_tar, whl["url"]: whl["_path"]}

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    behavior_file = tmp_path / "behavior.json"
    ssh_shim = _create_fake_ssh_shim(tmp_path, behavior_file=behavior_file)

    # 1. Mismatched request_id -> unknown (phase_b_invalid_reply)
    behavior_file.write_text(
        json.dumps({"custom_apply_reply": {"status": "ok", "request_id": "wrong-req-id"}, "custom_apply_rc": 0})
    )
    r_mis = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert r_mis["status"] == "unknown" and r_mis["reason"] == "phase_b_invalid_reply"

    # 2. Exit-code / status mismatch (status="ok" with rc=1) -> unknown!
    captured_req = []
    behavior_file.write_text(
        json.dumps({"custom_apply_reply": {"status": "bogus", "request_id": "x"}, "custom_apply_rc": 0})
    )
    r_bad_enum = setup.setup_host(
        "demo-box",
        lab_dir=lab,
        on_start=captured_req.append,
        downloader=_fake_download,
        ssh_executable=str(ssh_shim),
        profile_identity=identity,
    )
    assert r_bad_enum["status"] == "unknown" and r_bad_enum["reason"] == "phase_b_invalid_reply"

    # 3. Direct unit checks: contradictory replies, unhashable status, check-only string bools, & path-scoped redaction!
    # Contradictory ok with reason="device_occupied" & persisted="failed" -> rejected!
    ok_c1, _, _ = setup._validate_phase_b_reply(
        0,
        {"status": "ok", "request_id": "20261204T120000Z-aaaa0002", "reason": "device_occupied", "persisted_state_status": "failed"},
        False,
        expected_request_id="20261204T120000Z-aaaa0002",
        expected_stack_id="demo-stack",
        expected_recipe_sha256="1" * 64,
        artifact_by_sha={},
    )
    assert not ok_c1

    # Array-valued status MUST NOT raise TypeError!
    ok_arr, _, _ = setup._validate_phase_b_reply(
        0,
        {"status": [], "request_id": "20261204T120000Z-aaaa0002"},
        False,
        expected_request_id="20261204T120000Z-aaaa0002",
        expected_stack_id="demo-stack",
        expected_recipe_sha256="1" * 64,
        artifact_by_sha={},
    )
    assert not ok_arr

    # ok carrying nested state from different request / failed status -> rejected!
    ok_c2, _, _ = setup._validate_phase_b_reply(
        0,
        {
            "status": "ok",
            "request_id": "20261204T120000Z-aaaa0002",
            "reason": "installed",
            "persisted_state_status": "ready",
            "state": {"request_id": "different", "status": "failed", "stack_id": "demo-stack", "recipe_sha256": "1" * 64},
        },
        False,
        expected_request_id="20261204T120000Z-aaaa0002",
        expected_stack_id="demo-stack",
        expected_recipe_sha256="1" * 64,
        artifact_by_sha={},
    )
    assert not ok_c2

    # String "false" for boolean field on --check-only inspect -> rejected (never truthy)!
    fake_disk = {
        "free_bytes": 1000,
        "mountpoint": "/",
        "mount_dev": 1,
        "mount_ino": 2,
        "anchor_path": "/",
        "anchor_dev": 1,
        "anchor_ino": 2,
    }
    behavior_file.write_text(
        json.dumps(
            {
                "custom_inspect_reply": {
                    "ok": True,
                    "preflight_ok": "false",
                    "verified_ready_matches": "false",
                    "same_recipe_drift_candidate": False,
                    "work_root_status": "missing_root",
                    "disk": fake_disk,
                    "preflight": {},
                }
            }
        )
    )
    r_bad_bool = setup.setup_host(
        "demo-box", lab_dir=lab, check_only=True, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert r_bad_bool["status"] == "failed" and r_bad_bool["reason"] == "inspect_failed"

    # 3b. Self-contradictory --check-only reply (real bool True + nested failed state & conflicting request IDs)
    # MUST be rejected (NEVER returns status="ok")!
    behavior_file.write_text(
        json.dumps(
            {
                "custom_inspect_reply": {
                    "ok": True,
                    "preflight_ok": True,
                    "verified_ready_matches": True,
                    "same_recipe_drift_candidate": False,
                    "work_root_status": "valid",
                    "state_status": "present",
                    "state_request_id": "20261204T120000Z-aaaa0003",
                    "state": {
                        "status": "failed",
                        "request_id": "20261204T120000Z-aaaa0004",
                        "stack_id": identity.profile.stack_id,
                        "recipe_sha256": identity.recipe_sha256,
                    },
                    "disk": fake_disk,
                    "preflight": {"occupancy": "idle"},
                }
            }
        )
    )
    r_contra_chk = setup.setup_host(
        "demo-box", lab_dir=lab, check_only=True, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert r_contra_chk["status"] == "failed" and r_contra_chk["reason"] == "inspect_failed"

    # Also exercise contradictory --check-only AND reused-with-unconfirmed-drain directly through `cli.main`!
    real_setup_host = setup.setup_host
    monkeypatch.setattr(
        setup,
        "setup_host",
        lambda *a, **kw: real_setup_host(
            *a, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity, **kw
        ),
    )
    cli_rc_chk = cli.main(["host", "setup", "demo-box", "--lab", str(lab), "--check-only", "--json"])
    assert cli_rc_chk == 1
    cli_chk_out = json.loads(capsys.readouterr().out)
    assert cli_chk_out["status"] == "failed" and cli_chk_out["reason"] == "inspect_failed"

    # 3c. Phase B `reused` with `drain_unconfirmed=True` MUST be rejected as `unknown` (through CLI too)!
    behavior_file.write_text(
        json.dumps(
            {
                "custom_apply_echo_request_id": {
                    "status": "reused",
                    "reason": "already_ready",
                    "persisted_state_status": "ready",
                    "observed_ready_request_id": "20261204T120000Z-aaaa0005",
                    "drain_unconfirmed": True,
                    "state": {
                        "status": "ready",
                        "request_id": "20261204T120000Z-aaaa0005",
                        "stack_id": identity.profile.stack_id,
                        "recipe_sha256": identity.recipe_sha256,
                    },
                },
                "custom_apply_rc": 0,
            }
        )
    )
    cli_rc_reuse = cli.main(["host", "setup", "demo-box", "--lab", str(lab), "--json"])
    assert cli_rc_reuse == 1
    cli_reuse_out = json.loads(capsys.readouterr().out)
    assert cli_reuse_out["status"] == "unknown" and cli_reuse_out["reason"] == "phase_b_invalid_reply"
    monkeypatch.undo()

    # 3d. Remote reply injecting password in unknown reason, unknown nested field `preflight.extra.name`,
    # AND in recognized path `preflight.occupancy` with a non-enum value -> ALL scrubbed;
    # meanwhile a legitimate short enum (`preflight.occupancy == "idle"` even when secret == "idle") is preserved!
    behavior_file.write_text(
        json.dumps(
            {
                "custom_apply_echo_request_id": {
                    "status": "failed",
                    "reason": f"weird_{secret}_reason",
                    "host": "hijacked-host",
                    "error": f"failed with {secret}",
                    "preflight": {
                        "occupancy": f"idle {secret}",
                        "extra": {"name": f"leaked-{secret}-here"},
                    },
                },
                "custom_apply_rc": 1,
            }
        )
    )
    r_scrub = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert r_scrub["status"] == "failed" and r_scrub["reason"] == "remote_error"
    assert r_scrub["host"] == "demo-box"
    report_disk_txt = pathlib.Path(r_scrub["report_path"]).read_text(encoding="utf-8")
    assert secret not in report_disk_txt
    assert "***" in r_scrub["preflight"]["occupancy"]
    assert "***" in r_scrub["preflight"]["extra"]["name"]

    # Legitimate short enum preserved even when secret equals that enum string; invalid string in SAME path scrubbed!
    legit_redacted = setup._redact_report_values({"preflight": {"occupancy": "idle"}}, "idle")
    assert legit_redacted["preflight"]["occupancy"] == "idle"
    invalid_redacted = setup._redact_report_values({"preflight": {"occupancy": "not_idle_token"}}, "not_idle_token")
    assert invalid_redacted["preflight"]["occupancy"] == "***"

    # 3e. Dynamic diagnostic DICT KEYS containing secret are scrubbed AND collisions are disambiguated!
    behavior_file.write_text(
        json.dumps(
            {
                "custom_apply_echo_request_id": {
                    "status": "failed",
                    "reason": "apply_failed",
                    "error": "boom",
                    "preflight": {
                        "extra": {
                            f"label-{secret}": "val1",
                            "label-***": "val2",
                        }
                    },
                },
                "custom_apply_rc": 1,
            }
        )
    )
    r_dynkey = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    dyn_report_txt = pathlib.Path(r_dynkey["report_path"]).read_text(encoding="utf-8")
    assert secret not in dyn_report_txt
    extra_keys = set(r_dynkey["preflight"]["extra"].keys())
    assert extra_keys == {"label-***", "label-***#2"}, f"unexpected disambiguated keys: {extra_keys}"

    # 3f. Short password overlapping generated UTC timestamp (e.g. current year) MUST NOT corrupt
    # verified publishing `request_id` across full setup -> check-only -> reused + persisted report!
    year_secret = time.strftime("%Y", time.gmtime())
    work_overlap = tmp_path / "remote_root_overlap"
    overlap_base = tmp_path / "overlap_lab"
    overlap_base.mkdir()
    lab_overlap = _setup_lab(overlap_base, work_overlap, password=year_secret)
    ssh_clean = _create_fake_ssh_shim(overlap_base)
    r_pub = setup.setup_host(
        "demo-box", lab_dir=lab_overlap, downloader=_fake_download, ssh_executable=str(ssh_clean), profile_identity=identity
    )
    assert r_pub["status"] == "ok", r_pub
    pub_id = r_pub["request_id"]
    assert year_secret in pub_id

    r_chk = setup.setup_host(
        "demo-box", lab_dir=lab_overlap, check_only=True, ssh_executable=str(ssh_clean), profile_identity=identity
    )
    assert r_chk["status"] == "ok"
    assert r_chk["state_request_id"] == pub_id

    r_reused = setup.setup_host(
        "demo-box", lab_dir=lab_overlap, downloader=_fake_download, ssh_executable=str(ssh_clean), profile_identity=identity
    )
    assert r_reused["status"] == "reused"
    assert r_reused["observed_ready_request_id"] == pub_id
    assert r_reused["state"]["request_id"] == pub_id
    saved_reused = json.loads(pathlib.Path(r_reused["report_path"]).read_text(encoding="utf-8"))
    assert saved_reused["observed_ready_request_id"] == pub_id
    assert saved_reused["state"]["request_id"] == pub_id

    # 3g. Single canonical publishing-ID grammar: non-canonical ID (`req-003`) in state.json with password `3`
    # MUST be rejected before BOTH check-only `ok` AND `reused` (never returns mangled `req-00***`)!
    work_noncanon = tmp_path / "remote_root_noncanon"
    noncanon_base = tmp_path / "noncanon_lab"
    noncanon_base.mkdir()
    lab_nc = _setup_lab(noncanon_base, work_noncanon, password="3")
    ssh_nc = _create_fake_ssh_shim(noncanon_base)
    pf_with_topo = (
        "import json\n"
        "print(json.dumps({\n"
        "  'preflight_ok': True, 'support_tier': 'verified_target',\n"
        "  'resolved_devices': [3],\n"
        "  'physical_to_logical': {'3': 0},\n"
        "  'device_topology': {'3': {'logical_id': 0, 'bus_id': '0000:02:00.0', 'name': 'demo', 'pci_namespace_shared': False}},\n"
        "  'occupancy': 'idle', 'occupancy_detail': 'ok',\n"
        "  'stable_host_facts': {'arch': 'aarch64'},\n"
        "}))\n"
    )
    id_topo = _make_profile_identity(tmp_path / "topo_prof", uv_meta, py_meta, whl, preflight=pf_with_topo)
    r_nc_init = setup.setup_host(
        "demo-box", lab_dir=lab_nc, downloader=_fake_download, ssh_executable=str(ssh_nc), profile_identity=id_topo
    )
    assert r_nc_init["status"] == "ok", r_nc_init

    # 3h. With synthetic password "3", validated physical-card keys `"3"` in `device_topology` AND
    # `physical_to_logical` MUST be preserved for lookup by the reported card ID!
    assert r_nc_init["preflight"]["resolved_devices"] == [3]
    assert r_nc_init["preflight"]["device_topology"]["3"]["bus_id"] == "0000:02:00.0"
    assert r_nc_init["preflight"]["physical_to_logical"]["3"] == 0
    saved_nc_init = json.loads(pathlib.Path(r_nc_init["report_path"]).read_text(encoding="utf-8"))
    assert saved_nc_init["preflight"]["device_topology"]["3"]["bus_id"] == "0000:02:00.0"
    assert saved_nc_init["preflight"]["physical_to_logical"]["3"] == 0

    # Mutate state.json to non-canonical `req-003` -> BOTH check-only and apply MUST reject it!
    nc_state_path = work_noncanon / "envs" / "demo-stack" / "state.json"
    nc_state = json.loads(nc_state_path.read_text(encoding="utf-8"))
    nc_state["request_id"] = "req-003"
    nc_state_path.write_text(json.dumps(nc_state), encoding="utf-8")

    r_nc_chk = setup.setup_host(
        "demo-box", lab_dir=lab_nc, check_only=True, ssh_executable=str(ssh_nc), profile_identity=id_topo
    )
    assert r_nc_chk["status"] == "not_ready" and r_nc_chk["verified_ready_matches"] is False
    r_nc_apply = setup.setup_host(
        "demo-box", lab_dir=lab_nc, downloader=_fake_download, ssh_executable=str(ssh_nc), profile_identity=id_topo
    )
    assert r_nc_apply["status"] == "failed" and r_nc_apply["reason"] == "malformed_state"

    # Also verify lab validators themselves reject spoofed non-canonical `req-003` on BOTH inspect and reused!
    ok_nc_ins, _ = setup._validate_inspect_reply(
        0,
        {
            "ok": True,
            "preflight_ok": True,
            "verified_ready_matches": True,
            "same_recipe_drift_candidate": False,
            "work_root_status": "valid",
            "state_status": "present",
            "state_request_id": "req-003",
            "state": {
                "status": "ready",
                "request_id": "req-003",
                "stack_id": id_topo.profile.stack_id,
                "recipe_sha256": id_topo.recipe_sha256,
            },
            "disk": fake_disk,
            "preflight": {"occupancy": "idle"},
        },
        False,
        expected_stack_id=id_topo.profile.stack_id,
        expected_recipe_sha256=id_topo.recipe_sha256,
    )
    assert not ok_nc_ins
    ok_nc_b, _, _ = setup._validate_phase_b_reply(
        0,
        {
            "status": "reused",
            "reason": "already_ready",
            "request_id": "20261204T120000Z-aaaa0009",
            "persisted_state_status": "ready",
            "observed_ready_request_id": "req-003",
            "state": {
                "status": "ready",
                "request_id": "req-003",
                "stack_id": id_topo.profile.stack_id,
                "recipe_sha256": id_topo.recipe_sha256,
            },
        },
        False,
        expected_request_id="20261204T120000Z-aaaa0009",
        expected_stack_id=id_topo.profile.stack_id,
        expected_recipe_sha256=id_topo.recipe_sha256,
        artifact_by_sha={},
    )
    assert not ok_nc_b

    # 3i. Schema-looking diagnostic key inside `preflight.extra` (e.g. `"status"`) MUST be scrubbed when
    # secret == `"status"`, while root schema key `"status"` stays preserved!
    red_schema_diag = setup._redact_report_values(
        {
            "status": "failed",
            "preflight": {
                "resolved_devices": [3],
                "device_topology": {"3": {"logical_id": 0, "bus_id": "0000:02:00.0", "name": "demo"}},
                "extra": {"status": "val"},
            },
        },
        "status",
    )
    assert red_schema_diag["status"] == "failed"
    assert "status" not in red_schema_diag["preflight"]["extra"]
    assert red_schema_diag["preflight"]["extra"] == {"***": "val"}

    # 4. Lab surfaces explicit drain_unconfirmed notice immediately while remote supervisor stays alive holding locks!
    behavior_file.write_text(json.dumps({"hold_drain_unconfirmed": True}))
    t_du = time.monotonic()
    r_du = setup.setup_host(
        "demo-box",
        lab_dir=lab,
        timeout=15,
        downloader=_fake_download,
        ssh_executable=str(ssh_shim),
        profile_identity=identity,
    )
    assert r_du["status"] == "failed"
    assert r_du["reason"] == "drain_unconfirmed"
    assert r_du["drain_unconfirmed"] is True
    assert time.monotonic() - t_du < 5.0


def test_mountpoint_change_between_inspect_and_adopt_refuses_without_writing(tmp_path):
    """R2-4: If backing mountpoint disappears/changes between Phase A inspect and adopt,
    adopt MUST refuse BEFORE creating work_root or writing any file onto the fallback volume.
    """
    work_root = tmp_path / "fallback_root" / "c2kernel"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    identity = _make_profile_identity(tmp_path, uv_meta, py_meta, whl)
    lab = _setup_lab(tmp_path, work_root)
    sources = {uv_meta["url"]: uv_whl, py_meta["url"]: py_tar, whl["url"]: whl["_path"]}

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    behavior_file = tmp_path / "behavior.json"
    # Phase A inspect reports mountpoint="/expected-data-volume", while actual local FS mountpoint is different!
    behavior_file.write_text(json.dumps({"spoof_inspect_mountpoint": "/expected-data-volume"}))
    ssh_shim = _create_fake_ssh_shim(tmp_path, behavior_file=behavior_file)

    res = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert res["status"] == "failed"
    assert res["reason"] == "adopt_failed"
    assert "backing mountpoint changed" in (res.get("error") or "")
    assert not work_root.exists()

    # Replacement volume at IDENTICAL mountpoint & fstype (different mount_dev/anchor_dev) -> also refused cleanly!
    behavior_file.write_text(json.dumps({"spoof_inspect_mount_dev_delta": 17}))
    res_rep = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert res_rep["status"] == "failed"
    assert res_rep["reason"] == "adopt_failed"
    assert "device changed" in (res_rep.get("error") or "")
    assert not work_root.exists()


def test_post_discovery_resource_mutation_uses_original_in_memory_snapshot(tmp_path):
    """I6: Mutating smoke.py on disk AFTER `resolve_profile_identity()` MUST NOT alter the transmitted script."""
    work_root = tmp_path / "remote_root"
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    identity = _make_profile_identity(tmp_path, uv_meta, py_meta, whl)

    # Corrupt smoke.py on disk AFTER identity discovery!
    identity.profile.smoke_script_file.write_text("raise RuntimeError('TAMPERED ON DISK')\n", encoding="utf-8")

    lab = _setup_lab(tmp_path, work_root)
    ssh_shim = _create_fake_ssh_shim(tmp_path)
    sources = {uv_meta["url"]: uv_whl, py_meta["url"]: py_tar, whl["url"]: whl["_path"]}

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    res = setup.setup_host(
        "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=identity
    )
    assert res["status"] == "ok", res
    assert "TAMPERED ON DISK" not in (work_root / "envs" / "demo-stack" / "smoke.py").read_text(encoding="utf-8")


def test_report_preserves_declared_evidence_fields_and_surfaces_retained_stages(tmp_path):
    """Round-6 R2-5 & R2-4:
    1. Fixed evidence field names declared by core/profile (e.g. `profiler`, `arch`) stay intact in
       saved reports even when a synthetic password equals that field name, while diagnostic string
       values inside them AND identical labels under free-form `preflight.extra` are still scrubbed.
    2. `retained_stage_dirs` is rejected on `ok`/`reused` replies and surfaced in CLI summary on failed runs.
    """
    uv_meta, py_meta, uv_whl, py_tar = _build_fake_bootstrap_artifacts(tmp_path)
    whl = _build_pure_python_wheel(tmp_path, "demo-mod", "1.0.0", "demo_mod")
    sources = {uv_meta["url"]: uv_whl, py_meta["url"]: py_tar, whl["url"]: whl["_path"]}

    def _fake_download(url: str, dest: pathlib.Path) -> None:
        dest.write_bytes(sources[url].read_bytes())

    pf_with_evidence = (
        "import json\n"
        "print(json.dumps({\n"
        "  'preflight_ok': True, 'support_tier': 'verified_target',\n"
        "  'resolved_devices': [3],\n"
        "  'physical_to_logical': {'3': 0},\n"
        "  'device_topology': {'3': {'logical_id': 0, 'bus_id': '0000:02:00.0', 'name': 'demo', 'pci_namespace_shared': False}},\n"
        "  'occupancy': 'idle', 'occupancy_detail': 'ok',\n"
        "  'stable_host_facts': {'arch': 'aarch64', 'driver_version': '26.1.1'},\n"
        "  'extra': {'profiler': 'diag-val', 'arch': 'diag-arch'},\n"
        "}))\n"
    )
    smoke_with_evidence = (
        "import json, os, pathlib\n"
        "summary = {\n"
        "  'ok': True, 'verified_devices': [3], 'full_suite_device': 3,\n"
        "  'devices': {'3': {\n"
        "    'physical_device': 3, 'full_suite': True,\n"
        "    'profiler': {'csv_files': 1, 'data_rows': 4, 'note': 'profiler leaked arch here'},\n"
        "  }},\n"
        "}\n"
        "pathlib.Path(os.environ['C2KERNEL_SMOKE_RESULT_FILE']).write_text(json.dumps(summary), encoding='utf-8')\n"
    )
    declared_keys = (
        (("smoke_device",), ("profiler",)),
        (("smoke_device", "profiler"), ("csv_files", "data_rows", "note")),
    )

    for synth_secret in ("profiler", "arch"):
        case_dir = tmp_path / f"case_{synth_secret}"
        case_dir.mkdir()
        work_root = case_dir / "remote_root"
        lab = _setup_lab(case_dir, work_root, password=synth_secret)
        ssh_shim = _create_fake_ssh_shim(case_dir)
        ident = _make_profile_identity(
            case_dir,
            uv_meta,
            py_meta,
            whl,
            preflight=pf_with_evidence,
            smoke=smoke_with_evidence,
            report_schema_keys=declared_keys,
        )
        res = setup.setup_host(
            "demo-box", lab_dir=lab, downloader=_fake_download, ssh_executable=str(ssh_shim), profile_identity=ident
        )
        assert res["status"] == "ok", res
        saved = json.loads(pathlib.Path(res["report_path"]).read_text(encoding="utf-8"))

        # Fixed evidence keys MUST remain accessible by name in both return dict and saved report!
        for doc in (res, saved):
            assert "profiler" in doc["state"]["smoke_summary"]["devices"]["3"]
            prof_ev = doc["state"]["smoke_summary"]["devices"]["3"]["profiler"]
            assert prof_ev["csv_files"] == 1 and prof_ev["data_rows"] == 4
            # Diagnostic string value inside the fixed evidence dict MUST still be scrubbed!
            assert synth_secret not in prof_ev["note"]
            assert "***" in prof_ev["note"]
            assert "arch" in doc["state"]["verified_host_facts"]
            assert "arch" in doc["preflight"]["stable_host_facts"]
            # Identical label under free-form `preflight.extra` MUST be scrubbed!
            assert synth_secret not in doc["preflight"]["extra"]
            assert "***" in doc["preflight"]["extra"]

    # `ok` reply carrying non-empty `retained_stage_dirs` MUST be rejected; failed summary surfaces `Retained:`!
    ok_ret, _, _ = setup._validate_phase_b_reply(
        0,
        {
            "status": "ok",
            "reason": "installed",
            "request_id": "20261204T120000Z-aaaa0010",
            "persisted_state_status": "ready",
            "retained_stage_dirs": ["/data/c2kernel/python/.stage-python-1"],
            "state": {
                "status": "ready",
                "request_id": "20261204T120000Z-aaaa0010",
                "stack_id": "demo-stack",
                "recipe_sha256": "1" * 64,
            },
        },
        False,
        expected_request_id="20261204T120000Z-aaaa0010",
        expected_stack_id="demo-stack",
        expected_recipe_sha256="1" * 64,
        artifact_by_sha={},
    )
    assert not ok_ret

    summary = setup.format_setup_summary(
        {
            "host": "demo-box",
            "profile": "demo_chip",
            "stack_id": "demo-stack",
            "stack_version": "0.1.0",
            "request_id": "20261204T120000Z-aaaa0011",
            "status": "failed",
            "reason": "drain_unconfirmed",
            "drain_unconfirmed": True,
            "persisted_state_status": "building",
            "retained_stage_dirs": ["/data/c2kernel/python/.stage-python-999-abc"],
        }
    )
    assert "Retained:" in summary
    assert ".stage-python-999-abc" in summary

    # Round-7/8 R2-4: End-to-end `setup_host` with synthetic password `"python"` preserves ONLY a validated
    # generated Python stage path (`<work_root>/python/.stage-python-<ascii-pid>-<12hex>`) across returned
    # result, persisted JSON report, AND CLI summary, while scrubbing same-root mismatched parent/prefix pairs,
    # non-ASCII PID digits, unvalidated outside paths, and free-form remote error text!
    ret_case_dir = tmp_path / "case_retained_pw_match"
    ret_case_dir.mkdir()
    ret_work_root = ret_case_dir / "remote_root"
    ret_lab = _setup_lab(ret_case_dir, ret_work_root, password="python")
    ret_behavior = ret_case_dir / "behavior.json"
    valid_stage_path = f"{ret_work_root}/python/.stage-python-4242-0123456789ab"
    bad_parent_pair = f"{ret_work_root}/bin/.stage-python-4242-0123456789ab"
    bad_prefix_pair = f"{ret_work_root}/python/.stage-uv-4242-0123456789ab"
    bad_unicode_pid = f"{ret_work_root}/python/.stage-python-4\u066242-0123456789ab"
    bogus_stage_path = "/etc/python/unvalidated-stage"
    assert setup._is_valid_retained_stage_path(f"{ret_work_root}/bin/.stage-uv-4242-0123456789ab", str(ret_work_root)) is False
    ret_behavior.write_text(
        json.dumps(
            {
                "custom_apply_echo_request_id": {
                    "status": "failed",
                    "reason": "drain_unconfirmed",
                    "drain_unconfirmed": True,
                    "persisted_state_status": "building",
                    "error": "staged python check timed out for python worker",
                    "retained_stage_dirs": [
                        valid_stage_path,
                        bad_parent_pair,
                        bad_prefix_pair,
                        bad_unicode_pid,
                        bogus_stage_path,
                    ],
                },
                "custom_apply_rc": 1,
            }
        ),
        encoding="utf-8",
    )
    ret_ssh = _create_fake_ssh_shim(ret_case_dir, behavior_file=ret_behavior)
    ret_ident = _make_profile_identity(ret_case_dir, uv_meta, py_meta, whl)
    res_ret = setup.setup_host(
        "demo-box",
        lab_dir=ret_lab,
        downloader=_fake_download,
        ssh_executable=str(ret_ssh),
        profile_identity=ret_ident,
    )
    assert res_ret["status"] == "failed" and res_ret["reason"] == "drain_unconfirmed"
    saved_ret = json.loads(pathlib.Path(res_ret["report_path"]).read_text(encoding="utf-8"))
    summary_ret = setup.format_setup_summary(res_ret)
    expected_retained = [
        valid_stage_path,
        f"{ret_work_root}/bin/.stage-***-4242-0123456789ab",
        f"{ret_work_root}/***/.stage-uv-4242-0123456789ab",
        f"{ret_work_root}/***/.stage-***-4\u066242-0123456789ab",
        "/etc/***/unvalidated-stage",
    ]

    for doc in (res_ret, saved_ret):
        assert doc["retained_stage_dirs"] == expected_retained
        assert "python" not in doc["error"]
        assert "***" in doc["error"]
    retained_line = next(line for line in summary_ret.splitlines() if line.startswith("Retained:"))
    assert retained_line == f"Retained:   {', '.join(expected_retained)}"
    detail_line = next(line for line in summary_ret.splitlines() if line.startswith("Detail:"))
    assert "python" not in detail_line and "***" in detail_line


def test_artifact_mirrors_override_and_fallback(tmp_path, monkeypatch):
    item = {
        "kind": "python",
        "sha256": "a" * 64,
        "filename": "cpython.tar.gz",
        "url": "https://origin.example/cpython.tar.gz",
    }
    for empty_val in (None, "", "   ", "{}"):
        if empty_val is None:
            monkeypatch.delenv(setup.ARTIFACT_MIRROR_ENV, raising=False)
        else:
            monkeypatch.setenv(setup.ARTIFACT_MIRROR_ENV, empty_val)
        assert setup._resolve_artifact_download_url(item) == item["url"]

    monkeypatch.setenv(setup.ARTIFACT_MIRROR_ENV, json.dumps({"other.whl": "https://mirror.example/other.whl"}))
    assert setup._resolve_artifact_download_url(item) == item["url"]

    monkeypatch.setenv(setup.ARTIFACT_MIRROR_ENV, json.dumps({"cpython.tar.gz": "https://mirror.example/py.tgz"}))
    assert setup._resolve_artifact_download_url(item) == "https://mirror.example/py.tgz"

    monkeypatch.setenv(setup.ARTIFACT_MIRROR_ENV, "{not-json")
    with pytest.raises(ValueError, match="C2KERNEL_ARTIFACT_MIRRORS is not valid JSON"):
        setup._resolve_artifact_download_url(item)

    for bad_schema in ("[]", '"https://mirror.example/py.tgz"', "123", "null",
                       '{"": "https://mirror.example/py.tgz"}',
                       '{"cpython.tar.gz": ""}',
                       '{"cpython.tar.gz": "   "}',
                       '{"cpython.tar.gz": 123}'):
        monkeypatch.setenv(setup.ARTIFACT_MIRROR_ENV, bad_schema)
        with pytest.raises(ValueError, match="C2KERNEL_ARTIFACT_MIRRORS must be a JSON object"):
            setup._resolve_artifact_download_url(item)

    # Eager validation at setup_host() entry fails before hosts.toml lookup or SSH (including --check-only).
    monkeypatch.setenv(setup.ARTIFACT_MIRROR_ENV, "[]")
    with pytest.raises(ValueError, match="C2KERNEL_ARTIFACT_MIRRORS must be a JSON object"):
        setup.setup_host("any-host", check_only=True, lab_dir=tmp_path)
