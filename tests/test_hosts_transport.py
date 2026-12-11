"""Offline contract tests for hosts.toml validation and SSH transport."""

import os
import shutil
import stat
import subprocess

import pytest

from c2kernel import hosts, transport


def _write_hosts(lab_dir, text, mode=0o600):
    lab_dir.mkdir(parents=True, exist_ok=True)
    path = lab_dir / "hosts.toml"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def test_resolve_lab_dir_precedence_and_rejects_symlink_lab(tmp_path, monkeypatch):
    env_lab = tmp_path / "env-lab"
    arg_lab = tmp_path / "arg-lab"
    monkeypatch.setenv(hosts.LAB_DIR_ENV, str(env_lab))
    assert hosts.resolve_lab_dir() == env_lab.resolve()
    assert hosts.resolve_lab_dir(arg_lab) == arg_lab.resolve()
    monkeypatch.delenv(hosts.LAB_DIR_ENV)
    monkeypatch.chdir(tmp_path)
    assert hosts.resolve_lab_dir() == (tmp_path / ".c2kernel").resolve()

    # Symlink at the lab dir itself must be rejected before dereferencing
    real_dir = tmp_path / "real-lab"
    real_dir.mkdir(mode=0o700)
    link_lab = tmp_path / "link-lab"
    link_lab.symlink_to(real_dir)
    with pytest.raises(ValueError, match="lab directory must not be a symlink"):
        hosts.resolve_lab_dir(link_lab)


def test_load_hosts_missing_file_returns_empty(tmp_path):
    lab = tmp_path / ".c2kernel"
    assert hosts.load_hosts(lab) == {}
    with pytest.raises(ValueError, match="Host inventory not found"):
        hosts.host_record("example-npu", lab)


def test_load_hosts_rejects_symlinks_and_fifo_without_blocking(tmp_path):
    lab = tmp_path / ".c2kernel"
    lab.mkdir()
    real_target = tmp_path / "real.toml"
    real_target.write_text('[hosts.h]\naddress = "a"\n', encoding="utf-8")
    real_target.chmod(0o600)
    link = lab / "hosts.toml"
    link.symlink_to(real_target)
    with pytest.raises(ValueError, match="symlink"):
        hosts.load_hosts(lab)
    link.unlink()
    link.symlink_to(tmp_path / "missing-target.toml")
    with pytest.raises(ValueError, match="symlink"):
        hosts.load_hosts(lab)
    link.unlink()

    # FIFO must fail immediately without hanging
    os.mkfifo(link, 0o600)
    with pytest.raises(ValueError, match="regular file"):
        hosts.load_hosts(lab)


def test_load_password_host_with_plus_and_dash_username_and_0400_mode(tmp_path):
    lab = tmp_path / ".c2kernel"
    _write_hosts(
        lab,
        '[hosts.example-npu]\naddress = "192.0.2.10"\nport = 32222\nuser = "root+vm-abc123"\npassword = "s3cr3t!"\n',
        mode=0o400,
    )
    record = hosts.host_record("example-npu", lab)
    assert record == {
        "address": "192.0.2.10",
        "port": 32222,
        "user": "root+vm-abc123",
        "password": "s3cr3t!",
    }
    redacted = hosts.redact_record(record)
    assert "password" not in redacted
    assert redacted["auth"] == "password"


def test_devices_optional_and_normalized_when_present(tmp_path):
    lab = tmp_path / ".c2kernel"
    _write_hosts(lab, '[hosts.gpu]\naddress = "gpu-box"\ndevices = [4, 1, 4]\n')
    record = hosts.host_record("gpu", lab)
    assert record["devices"] == [1, 4]
    assert hosts.redact_record(record)["auth"] == "key"


@pytest.mark.parametrize(
    ("toml_text", "pattern"),
    [
        ('[hosts.h]\naddress = "a"\nextra = 1\n', "unknown field"),
        ('[hosts.h]\nport = 22\n', "address"),
        ('[hosts.h]\naddress = "-oProxyCommand=x"\n', "address"),
        ('[hosts.h]\naddress = "a b"\n', "address"),
        ('[hosts.h]\naddress = "u@a"\n', "address"),
        ('[hosts.h]\naddress = "a"\nport = 0\n', "1..65535"),
        ('[hosts.h]\naddress = "a"\nport = 65536\n', "1..65535"),
        ('[hosts.h]\naddress = "a"\nport = true\n', "1..65535"),
        ('[hosts.h]\naddress = "a"\nuser = "-l"\n', "user"),
        ('[hosts.h]\naddress = "a"\nuser = "a@b"\n', "user"),
        ('[hosts.h]\naddress = "a"\npassword = ""\n', "password"),
        ('[hosts.h]\naddress = "a"\npassword = "line1\\nline2"\n', "password"),
        ('[hosts.h]\naddress = "a"\ndevices = []\n', "non-empty list of non-negative integers"),
        ('[hosts.h]\naddress = "a"\ndevices = [-1]\n', "non-empty list of non-negative integers"),
        ('[hosts.h]\naddress = "a"\ndevices = [true]\n', "non-empty list of non-negative integers"),
        ('[h]\naddress = "a"\n', "top-level key"),
    ],
)
def test_field_validation_rejects_invalid_entries(tmp_path, toml_text, pattern):
    lab = tmp_path / ".c2kernel"
    _write_hosts(lab, toml_text)
    with pytest.raises(ValueError, match=pattern):
        hosts.load_hosts(lab)


def test_errors_never_echo_mistyped_secrets(tmp_path):
    lab = tmp_path / ".c2kernel"
    for bad_toml in (
        '[hosts.h]\naddress = "a"\npassword = "TOP-SECRET-999"\nbroken =\n',
        '[hosts.h]\naddress = "a"\nTOP_SECRET_KEY = 1\n',
        '[TOP_SECRET_SECTION]\naddress = "a"\n',
        '[hosts."bad TOP_SECRET_NAME"]\naddress = "a"\n',
    ):
        _write_hosts(lab, bad_toml)
        with pytest.raises(ValueError) as exc_info:
            hosts.load_hosts(lab)
        assert "TOP-SECRET-999" not in str(exc_info.value)
        assert "TOP_SECRET" not in str(exc_info.value)


@pytest.mark.parametrize("bad_mode", [0o644, 0o640, 0o604, 0o660])
def test_rejects_group_or_other_accessible_hosts_file(tmp_path, bad_mode):
    lab = tmp_path / ".c2kernel"
    _write_hosts(lab, '[hosts.h]\naddress = "a"\n', mode=bad_mode)
    with pytest.raises(ValueError, match="chmod 600"):
        hosts.load_hosts(lab)


def test_ensure_known_hosts_enforces_exact_0700_0600_rejects_symlink_and_fifo(tmp_path):
    lab = tmp_path / "dir with space" / ".c2kernel"
    kh = transport.ensure_known_hosts(lab)
    assert kh == lab.resolve() / "state" / "known_hosts"
    assert stat.S_IMODE(kh.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(kh.stat().st_mode) == 0o600

    # Non-0600 (both wide 0644 and read-only 0400) on writable known_hosts must be rejected
    for bad_kh_mode in (0o644, 0o400):
        kh.chmod(bad_kh_mode)
        with pytest.raises(ValueError, match="chmod 600"):
            transport.ensure_known_hosts(lab)
    kh.chmod(0o600)

    # FIFO known_hosts must fail immediately without hanging
    kh.unlink()
    os.mkfifo(kh, 0o600)
    with pytest.raises(ValueError, match="regular file"):
        transport.ensure_known_hosts(lab)
    kh.unlink()

    # Symlink known_hosts must be rejected
    outside = tmp_path / "outside_kh"
    outside.write_text("", encoding="utf-8")
    outside.chmod(0o600)
    kh.symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        transport.ensure_known_hosts(lab)
    kh.unlink()

    # Non-0700 or symlink on existing state/ dir must be rejected
    for bad_dir_mode in (0o755, 0o500):
        kh.parent.chmod(bad_dir_mode)
        with pytest.raises(ValueError, match="chmod 700"):
            transport.ensure_known_hosts(lab)
    kh.parent.chmod(0o700)
    kh.parent.rmdir()
    ext_dir = tmp_path / "ext_state"
    ext_dir.mkdir(mode=0o700)
    kh.parent.symlink_to(ext_dir)
    with pytest.raises(ValueError, match="symlink"):
        transport.ensure_known_hosts(lab)


def test_ssh_command_isolates_known_hosts_escapes_percent_rejects_dollar_and_hides_password(tmp_path):
    kh = tmp_path / "dir 100% space" / "known_hosts"
    pw_rec = {"address": "192.0.2.10", "port": 32222, "user": "root+vm-1", "password": "secret-value"}
    cmd = transport.ssh_exec_command(pw_rec, "sh", "-s", known_hosts=kh)
    joined = " ".join(cmd)
    expected_kh = str(kh).replace("%", "%%")
    assert f'UserKnownHostsFile="{expected_kh}"' in cmd
    assert "-F" in cmd and cmd[cmd.index("-F") + 1] == "/dev/null"
    assert "ProxyJump=none" in cmd
    assert "BatchMode=no" in cmd
    assert "PubkeyAuthentication=no" in cmd
    assert "ControlMaster=no" in cmd
    assert "ControlPath=none" in cmd
    assert "ClearAllForwardings=yes" in cmd
    assert "ForwardAgent=no" in cmd
    assert "ForwardX11=no" in cmd
    assert "PermitLocalCommand=no" in cmd
    assert "ServerAliveInterval=30" in cmd
    assert "ServerAliveCountMax=6" in cmd
    assert "NumberOfPasswordPrompts=1" in cmd
    assert "-p" in cmd and cmd[cmd.index("-p") + 1] == "32222"
    assert cmd[-4:] == ["--", "root+vm-1@192.0.2.10", "sh", "-s"]
    assert "secret-value" not in joined

    sftp_cmd = transport.ssh_sftp_probe_command(pw_rec, known_hosts=kh)
    assert "ServerAliveInterval=30" in sftp_cmd
    assert "ServerAliveCountMax=6" in sftp_cmd
    assert sftp_cmd[-5:] == ["-T", "-s", "--", "root+vm-1@192.0.2.10", "sftp"]

    key_cmd = transport.ssh_exec_command({"address": "gpu-box"}, "sh", "-s", known_hosts=kh)
    assert "-F" not in key_cmd
    assert "BatchMode=yes" in key_cmd
    assert "ProxyJump=none" in key_cmd
    assert "ControlMaster=no" in key_cmd
    assert "ControlPath=none" in key_cmd
    assert "ServerAliveInterval=30" in key_cmd
    assert "ServerAliveCountMax=6" in key_cmd

    for bad_kh in ('/tmp/bad"quote/kh', "/tmp/${HOME}/kh", "/tmp/bad\nkh"):
        with pytest.raises(ValueError, match="known_hosts"):
            transport.ssh_options({"address": "gpu-box"}, known_hosts=bad_kh)


@pytest.mark.skipif(shutil.which("ssh") is None, reason="requires local ssh binary")
def test_openssh_effective_config_resists_hostile_ssh_config_and_proves_fixture_loaded(tmp_path):
    bad_cfg = tmp_path / "hostile_ssh_config"
    bad_cfg.write_text(
        "Host gpu-box\n"
        "  HostName 192.0.2.55\n"
        "  User alias-user\n"
        "  ProxyJump jump.example.com\n"
        "Host *\n"
        "  BatchMode yes\n"
        "  ControlMaster auto\n"
        "  ControlPath ~/.ssh/cm-%r@%h:%p\n"
        "  ControlPersist 10m\n"
        "  ForwardAgent yes\n"
        "  ForwardX11 yes\n"
        "  LocalForward 9999 127.0.0.1:9999\n"
        "  PermitLocalCommand yes\n"
        "  ServerAliveInterval 0\n"
        "  ServerAliveCountMax 1\n"
        "  SendEnv *\n",
        encoding="utf-8",
    )
    kh = tmp_path / "lab" / "state" / "known_hosts"
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"}

    # Password mode carries its own `-F /dev/null`, ignoring hostile config completely
    pw_opts = transport.ssh_options(
        {"address": "192.0.2.10", "port": 32222, "user": "root+vm-1", "password": "pw"},
        known_hosts=kh,
    )
    pw_out = subprocess.run(
        ["ssh", "-G", *pw_opts, "--", "root+vm-1@192.0.2.10"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    pw_kv = dict(line.split(" ", 1) for line in pw_out.splitlines() if " " in line)
    assert pw_kv["batchmode"] == "no"
    assert pw_kv["controlmaster"] == "false"
    assert pw_kv["controlpersist"] == "no"
    assert pw_kv["forwardagent"] == "no"
    assert pw_kv["forwardx11"] == "no"
    assert pw_kv["permitlocalcommand"] == "no"
    assert pw_kv["serveraliveinterval"] == "30"
    assert pw_kv["serveralivecountmax"] == "6"
    assert "sendenv" not in pw_kv
    assert "localforward" not in pw_kv
    assert "controlpath" not in pw_kv
    assert "proxyjump" not in pw_kv
    assert pw_kv["userknownhostsfile"] == str(kh)

    # Key mode explicitly loads bad_cfg via `-F`: prove alias fields loaded while dangerous options blocked
    key_opts = transport.ssh_options({"address": "gpu-box"}, known_hosts=kh)
    key_out = subprocess.run(
        ["ssh", "-G", "-F", str(bad_cfg), *key_opts, "--", "gpu-box"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    key_kv = dict(line.split(" ", 1) for line in key_out.splitlines() if " " in line)
    assert key_kv["hostname"] == "192.0.2.55"
    assert key_kv["user"] == "alias-user"
    assert key_kv["batchmode"] == "yes"
    assert key_kv["controlmaster"] == "false"
    assert key_kv["forwardagent"] == "no"
    assert key_kv["permitlocalcommand"] == "no"
    assert key_kv["serveraliveinterval"] == "30"
    assert key_kv["serveralivecountmax"] == "6"
    assert "proxyjump" not in key_kv
    assert "localforward" not in key_kv
    assert "controlpath" not in key_kv
    assert key_kv["userknownhostsfile"] == str(kh)


def test_child_env_injects_for_password_and_scrubs_for_key():
    ambient = {
        "PATH": "/usr/bin:/bin",
        transport.PASSWORD_ENV: "stale-pw",
        "SSH_ASKPASS": "/stale",
        "SSH_ASKPASS_REQUIRE": "force",
    }
    key_env = transport.child_env({"address": "gpu-box"}, base_env=ambient)
    assert transport.PASSWORD_ENV not in key_env
    assert "SSH_ASKPASS" not in key_env
    assert "SSH_ASKPASS_REQUIRE" not in key_env

    pw_env = transport.child_env({"address": "192.0.2.10", "password": "pw-123"}, base_env=ambient)
    assert pw_env["SSH_ASKPASS"] == str(transport.ASKPASS)
    assert pw_env["SSH_ASKPASS_REQUIRE"] == "force"
    assert pw_env[transport.PASSWORD_ENV] == "pw-123"


def test_askpass_script_is_executable_and_outputs_password():
    assert transport.ASKPASS.is_file()
    assert os.access(transport.ASKPASS, os.X_OK)
    res = subprocess.run(
        [str(transport.ASKPASS)],
        env={"PATH": "/usr/bin:/bin", transport.PASSWORD_ENV: "p@ss+word!"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert res.stdout == "p@ss+word!\n"


def test_parse_openssh_version():
    assert transport.parse_openssh_version("OpenSSH_9.0p1, LibreSSL 3.3.6") == (9, 0)
    assert transport.parse_openssh_version("OpenSSH_8.4p1 Ubuntu-5ubuntu1") == (8, 4)
    assert transport.parse_openssh_version("Dropbear v2022.83") is None
