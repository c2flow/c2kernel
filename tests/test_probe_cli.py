"""Offline tests for probe orchestration, SFTP framing, redaction invariants, and non-mutating safety."""

import importlib.metadata
import json
import pathlib
import shutil
import subprocess
import sys
import time
from unittest import mock

import pytest

from c2kernel import cli, probe, remote_probe, transport


def _write_hosts(lab_dir, text):
    lab_dir.mkdir(parents=True, exist_ok=True)
    path = lab_dir / "hosts.toml"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def test_cli_host_list_redacts_passwords(tmp_path, capsys):
    lab = tmp_path / ".c2kernel"
    _write_hosts(
        lab,
        '[hosts.npu]\naddress = "192.0.2.10"\nport = 32222\nuser = "root+vm-1"\npassword = "NEVER-SHOW"\n'
        '[hosts.gpu]\naddress = "gpu-box"\ndevices = [0]\n',
    )
    rc = cli.main(["host", "list", "--lab", str(lab), "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "NEVER-SHOW" not in out
    data = json.loads(out)
    assert data["hosts"]["npu"]["auth"] == "password"
    assert "password" not in data["hosts"]["npu"]
    assert data["hosts"]["gpu"]["auth"] == "key"
    assert data["hosts"]["gpu"]["devices"] == [0]


def test_sftp_handshake_validates_complete_frame_rejects_truncated_and_scrubs_straddling_stderr():
    silent = probe.run_sftp_handshake(["/usr/bin/true"], timeout=5)
    assert silent["status"] == "failed"
    assert silent["protocol_version"] is None

    # Truncated VERSION frame declaring 121-byte payload but sending only 9 bytes must fail
    trunc_code = "import struct, sys; sys.stdout.buffer.write(struct.pack('>IBI', 121, 2, 3)); sys.stdout.buffer.flush()"
    trunc = probe.run_sftp_handshake([sys.executable, "-B", "-c", trunc_code], timeout=5)
    assert trunc["status"] == "failed"
    assert "incomplete SFTP VERSION frame" in trunc["error"]

    # Secret straddling a large stderr truncation boundary must still be scrubbed completely
    secret = "BOUNDARY-SECRET-XYZ-42"
    stderr_code = (
        f"import sys; sys.stderr.write('a' * 2040 + {secret!r} + 'z' * 5000); sys.stderr.flush(); sys.exit(1)"
    )
    straddled = probe.run_sftp_handshake([sys.executable, "-B", "-c", stderr_code], timeout=5, secret=secret)
    assert straddled["status"] == "failed"
    assert "BOUNDARY-SECRET" not in straddled["error"]

    sftp_srv = pathlib.Path("/usr/libexec/sftp-server")
    if sftp_srv.is_file():
        real = probe.run_sftp_handshake([str(sftp_srv), "-R"], timeout=5)
        assert real["status"] == "ok"
        assert real["protocol_version"] == 3
        assert real["error"] is None


def test_bounded_secret_scrubber_exact_chunk_invariance_and_retained_bound():
    # Exact chunk-invariance against one-shot replacement, including secret starting with replacement char '*'
    cases = [
        ("中文密码", "前缀-中文密码-后缀-" * 5),
        ("*甲", "*甲甲甲甲"),
        ("aba", "ababa-aba-xx"),
    ]
    for secret, text in cases:
        payload = text.encode("utf-8")
        expected = text.replace(secret, "***")
        for chunk_size in (1, 2, 3, 7, len(payload)):
            scrubber = probe._BoundedSecretScrubber(secret, max_bytes=2048)
            for idx in range(0, len(payload), chunk_size):
                scrubber.feed_bytes(payload[idx : idx + chunk_size])
                assert len(scrubber._kept) <= 2048
                assert len(scrubber._pending) <= scrubber._overlap
            assert scrubber.finish() == expected

    # Single-byte secret (overlap == 0) must keep retained buffers <= max_bytes during streaming
    one_byte = probe._BoundedSecretScrubber("a", max_bytes=2048)
    for _ in range(64):
        one_byte.feed_bytes(b"ab" * 50)
        assert len(one_byte._kept) + len(one_byte._pending) <= 2048
    out = one_byte.finish()
    assert "a" not in out
    assert len(out.encode("utf-8")) <= 2048


@pytest.mark.parametrize("tricky_password", ["ok", "24", "host", "a", "sync", "*甲", "ULTRA-SECRET-TOKEN-9876"])
def test_probe_host_password_value_never_corrupts_statuses_detail_keys_or_types(tmp_path, tricky_password):
    lab = tmp_path / ".c2kernel"
    _write_hosts(
        lab,
        f'[hosts.npu]\naddress = "192.0.2.10"\nport = 32222\nuser = "root+vm-1"\npassword = "{tricky_password}"\n',
    )
    fake_remote = {
        "hostname": f"box-{tricky_password}",
        "user": "root",
        "uname": {"sysname": "Linux", "release": "5.10", "machine": "aarch64"},
        "os_release": {"pretty_name": "openEuler 24.03"},
        "in_container": True,
        "cpu_count": 24,
        "mem_total_gib": 128.0,
        "disks": [
            {"path": "/", "free_gib": 80.5, "total_gib": 200.0},
            {"path": f"/mnt/{tricky_password}", "free_gib": 1.0, "total_gib": 2.0},
        ],
        "devices": {"davinci": ["/dev/davinci0"]},
        "ascend": {
            "entries": ["ascend-toolkit"],
            "compilers": {"bisheng": "/usr/local/Ascend/bin/bisheng"},
            "version_files": [
                {"path": f"/opt/{tricky_password}/version.cfg", "content": f"ver={tricky_password}"},
                "malformed-entry",
            ],
        },
        "accelerators": {"npu_smi": {"ok": True, "stdout": f"910B4 output {tricky_password}"}},
        "tools": {
            "rsync": {"path": "/usr/bin/rsync", "ok": True, "version": "rsync 3.2"},
            "scp": {"path": "/usr/bin/scp", "ok": True, "version": ""},
        },
        "python_envs": [{"executable": "/usr/bin/python3", "version": "3.11.6", "packages": {"torch": "2.6.0"}}],
    }

    # Case 1: Successful SFTP v3 + rsync ok — statuses, schema keys, and probe-defined detail keys stay intact
    with (
        mock.patch.object(transport, "check_local_openssh", return_value=(9, 0)),
        mock.patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=json.dumps(fake_remote) + "\n", stderr=""),
        ),
        mock.patch.object(
            probe,
            "run_sftp_handshake",
            return_value={"status": "ok", "protocol_version": 3, "error": None},
        ),
    ):
        ok_report = probe.probe_host("npu", lab_dir=lab, timeout=5)

    assert set(ok_report.keys()) == {"host", "config", "known_hosts", "transfer", "remote"}
    assert ok_report["host"] == "npu"
    assert ok_report["config"]["auth"] == "password"
    assert ok_report["remote"]["cpu_count"] == 24
    assert type(ok_report["remote"]["cpu_count"]) is int
    assert "hostname" in ok_report["remote"]
    assert "davinci" in ok_report["remote"]["devices"]
    assert "rsync" in ok_report["remote"]["tools"]
    assert "scp" in ok_report["remote"]["tools"]
    assert "npu_smi" in ok_report["remote"]["accelerators"]
    assert "bisheng" in ok_report["remote"]["ascend"]["compilers"]
    assert "torch" in ok_report["remote"]["python_envs"][0]["packages"]
    assert ok_report["transfer"] == {
        "sftp_handshake": "ok",
        "sftp_protocol_version": 3,
        "sftp_error": None,
        "remote_rsync": "ok",
        "remote_scp": "found",
    }

    # Case 2: Real run_sftp_handshake stderr path — scrubbed ONCE (no double-redaction on "*甲甲甲甲")
    raw_sftp_err = f"denied {tricky_password}甲甲甲"
    fake_sftp_cmd = [sys.executable, "-B", "-c", f"import sys; sys.stderr.write({raw_sftp_err!r}); sys.exit(1)"]
    with (
        mock.patch.object(transport, "check_local_openssh", return_value=(9, 0)),
        mock.patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=json.dumps(fake_remote) + "\n", stderr=""),
        ),
        mock.patch.object(transport, "ssh_sftp_probe_command", return_value=fake_sftp_cmd),
    ):
        report = probe.probe_host("npu", lab_dir=lab, timeout=5)

    assert report["transfer"]["sftp_handshake"] == "failed"
    assert report["transfer"]["sftp_error"] == raw_sftp_err.replace(tricky_password, "***")
    assert report["transfer"]["remote_rsync"] == "ok"
    assert report["transfer"]["remote_scp"] == "found"
    assert tricky_password not in report["remote"]["hostname"]
    assert tricky_password not in report["remote"]["accelerators"]["npu_smi"]["stdout"]
    if not tricky_password.startswith("*"):
        assert tricky_password not in report["transfer"]["sftp_error"]
    assert report["remote"]["disks"][1]["path"] == "/mnt/***"
    assert report["remote"]["ascend"]["version_files"][0]["path"] == "/opt/***/version.cfg"
    assert report["remote"]["ascend"]["version_files"][0]["content"] == "ver=***"
    summary = probe.format_probe_summary(report)
    assert "Ascend entries:" in summary
    assert "Ascend version files: ['/opt/***/version.cfg']" in summary
    if tricky_password == "ULTRA-SECRET-TOKEN-9876":
        assert tricky_password not in json.dumps(report)
        assert tricky_password not in summary


def test_probe_host_non_json_scrubs_before_truncating_at_300_chars(tmp_path):
    lab = tmp_path / ".c2kernel"
    secret = "ULTRA-SECRET-TOKEN-9876"
    _write_hosts(lab, f'[hosts.npu]\naddress = "192.0.2.10"\npassword = "{secret}"\n')
    straddling = ("x" * 292) + secret + "tail"
    with (
        mock.patch.object(transport, "check_local_openssh", return_value=(9, 0)),
        mock.patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=straddling, stderr=""),
        ),
    ):
        with pytest.raises(RuntimeError, match="non-JSON") as exc_info:
            probe.probe_host("npu", lab_dir=lab)
    assert "ULTRA-SECRET" not in str(exc_info.value)


def test_probe_host_honest_unchecked_status_on_pythonless_fallback(tmp_path):
    lab = tmp_path / ".c2kernel"
    _write_hosts(lab, '[hosts.min]\naddress = "192.0.2.11"\n')
    fallback_json = '{"hostname":"tiny","uname":{"sysname":"Linux","release":"5.10","machine":"x86_64"},"python3":null}\n'
    with (
        mock.patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=fallback_json, stderr=""),
        ),
        mock.patch.object(
            probe,
            "run_sftp_handshake",
            return_value={"status": "ok", "protocol_version": 3, "error": None},
        ),
    ):
        report = probe.probe_host("min", lab_dir=lab)
    assert report["transfer"]["sftp_handshake"] == "ok"
    assert report["transfer"]["sftp_protocol_version"] == 3
    assert report["transfer"]["remote_rsync"] == "unchecked"
    assert report["transfer"]["remote_scp"] == "unchecked"


def test_remote_probe_preserves_conda_registry_and_survives_metadata_permission_error(tmp_path, monkeypatch):
    fake_home = tmp_path / "home"
    conda_dir = fake_home / ".conda"
    conda_dir.mkdir(parents=True)
    reg = conda_dir / "environments.txt"
    before_text = "/nonexistent/stale-env-1\n/nonexistent/stale-env-2\n"
    reg.write_text(before_text, encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))

    with mock.patch.object(importlib.metadata, "version", side_effect=PermissionError("denied")):
        data = remote_probe.collect()

    assert reg.read_text(encoding="utf-8") == before_text
    assert isinstance(data["hostname"], str) and data["hostname"]
    assert "uname" in data
    assert data["python_envs"][0]["package_errors"]


def test_remote_probe_shell_wrapper_executes_locally_and_emits_valid_json():
    proc = subprocess.run(
        ["sh", "-s"],
        input=probe.build_remote_shell_script(),
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert isinstance(data["hostname"], str) and data["hostname"]
    assert isinstance(data.get("disks"), list)
    assert isinstance(data.get("tools"), dict)
    assert isinstance(data.get("python_envs"), list) and len(data["python_envs"]) >= 1


def test_remote_probe_expired_budget_maps_rsync_to_unchecked_and_bounds_run_cmd():
    with mock.patch.object(shutil, "which", side_effect=lambda name, path=None: f"/usr/bin/{name}" if name in ("rsync", "scp") else None):
        tools = remote_probe.discover_tools(deadline=time.monotonic() - 1.0)
    assert tools["rsync"]["skipped"] == "budget_exceeded"
    assert probe._classify_remote_tool(tools, "rsync", check_exit=True) == "unchecked"
    assert probe._classify_remote_tool(tools, "scp", check_exit=False) == "found"

    res = remote_probe.run_cmd([sys.executable, "-B", "-c", "print('x' * 20000)"], timeout=5, max_stdout=512)
    assert res["ok"] is True
    assert len(res["stdout"]) == 512


def test_remote_probe_budget_starts_after_local_metadata_collection():
    clock = [100.0]
    seen_remaining = []

    def slow_os_release():
        clock[0] += 20.0
        return {"pretty_name": "synthetic"}

    def record_accel(deadline):
        seen_remaining.append(deadline - clock[0])
        return {}

    with (
        mock.patch.object(remote_probe.time, "monotonic", side_effect=lambda: clock[0]),
        mock.patch.object(remote_probe, "read_os_release", side_effect=slow_os_release),
        mock.patch.object(remote_probe, "discover_accelerators", side_effect=record_accel),
        mock.patch.object(remote_probe, "discover_tools", return_value={}),
        mock.patch.object(remote_probe, "discover_python_envs", return_value=[]),
    ):
        remote_probe.collect(budget_seconds=18.0)

    assert seen_remaining == [18.0]


def test_remote_probe_escapes_ascend_root_globs_and_isolates_malformed_extra_python(tmp_path, monkeypatch):
    # Two sibling Ascend roots: literal `CANN [dev]` must never match sibling `CANN d`
    dev_root = tmp_path / "CANN [dev]"
    sib_root = tmp_path / "CANN d"
    dev_root.mkdir()
    sib_root.mkdir()
    (dev_root / "version.cfg").write_text("version=dev-exact\n", encoding="utf-8")
    (dev_root / "set_env.sh").write_text("# dev\n", encoding="utf-8")
    (sib_root / "version.cfg").write_text("version=wrong-sibling\n", encoding="utf-8")
    (sib_root / "set_env.sh").write_text("# wrong\n", encoding="utf-8")

    monkeypatch.setenv("ASCEND_HOME_PATH", str(dev_root))
    monkeypatch.delenv("ASCEND_TOOLKIT_HOME", raising=False)
    orig_isdir = remote_probe.os.path.isdir
    with mock.patch.object(
        remote_probe.os.path,
        "isdir",
        side_effect=lambda p: False if str(p) == "/usr/local/Ascend" else orig_isdir(p),
    ):
        ascend = remote_probe.discover_ascend()

    assert ascend is not None
    assert ascend["roots"] == [str(dev_root)]
    assert ascend["version_files"] == [{"path": str(dev_root / "version.cfg"), "content": "version=dev-exact"}]
    assert ascend["env_scripts"] == [str(dev_root / "set_env.sh")]

    # Non-dict JSON from an extra Python interpreter must not wipe out the whole python_envs list
    fake_env = tmp_path / "fake-conda-env"
    fake_bin = fake_env / "bin"
    fake_bin.mkdir(parents=True)
    fake_py = fake_bin / "python"
    fake_py.write_text("#!/bin/sh\nprintf '[]\\n'\n", encoding="utf-8")
    fake_py.chmod(0o755)
    with mock.patch.object(remote_probe, "_read_conda_env_roots", return_value=[str(fake_env)]):
        envs = remote_probe.discover_python_envs(deadline=time.monotonic() + 5.0)
    assert len(envs) == 2
    assert envs[0]["executable"] == sys.executable
    assert envs[1] == {"executable": str(fake_py), "error": "invalid json object"}


def test_cli_probe_returns_nonzero_on_error(tmp_path, capsys):
    lab = tmp_path / ".c2kernel"
    rc = cli.main(["host", "probe", "missing", "--lab", str(lab)])
    assert rc == 1
    assert "error:" in capsys.readouterr().err
