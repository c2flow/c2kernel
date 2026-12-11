"""Tests for the host inventory, profile contract, and public package hygiene."""

from dataclasses import replace
import importlib.metadata
import json
import os
import pathlib
import stat
import unicodedata

import pytest

from c2kernel import cli, hosts, profiles, remote_exec


@pytest.fixture
def host_inventory(tmp_path):
    file = tmp_path / "hosts.toml"
    file.write_text('[hosts.box]\naddress="test.invalid"\ndevices=[1,3]\n[hosts.other]\naddress="other.invalid"\n')
    file.chmod(0o600)
    return tmp_path


def test_active_hosts_view(host_inventory, monkeypatch):
    monkeypatch.delenv("C2KERNEL_HOSTS", raising=False)
    base = hosts.load_hosts(host_inventory)
    assert set(base) == {"box", "other"}
    monkeypatch.setenv("C2KERNEL_HOSTS", '{"box": {}}')
    assert hosts.load_hosts(host_inventory) == {"box": base["box"]}
    monkeypatch.setenv("C2KERNEL_HOSTS", '{"box": {"devices": [3]}, "other": {}}')
    assert hosts.load_hosts(host_inventory) == {**base, "box": {**base["box"], "devices": [3]}}


@pytest.mark.parametrize("projection", ["", "[]", "{}", '{"absent": {}}', '{"box": null}',
                                       '{"box": {"address":"other"}}', '{"box": {"password":"bad"}}',
                                       '{"box": {"devices":[]}}', '{"box": {"devices":[-1]}}',
                                       '{"box": {"devices":[true]}}'])
def test_reject_invalid_hosts_projection(host_inventory, monkeypatch, projection):
    monkeypatch.setenv("C2KERNEL_HOSTS", projection)
    with pytest.raises(ValueError):
        hosts.load_hosts(host_inventory)


def _write_minimal_profile_files(root: pathlib.Path) -> profiles.HostProfile:
    root.mkdir(parents=True, exist_ok=True)
    pyproject = root / "pyproject.toml"
    lock = root / "uv.lock"
    plan = root / "install-plan.json"
    prelude = root / "activate_prelude.sh"
    preflight = root / "preflight.py"
    smoke = root / "smoke.py"

    pyproject.write_text('[project]\nname = "demo-stack"\nversion = "1.2.3"\n', encoding="utf-8")
    lock.write_text("version = 1\n", encoding="utf-8")
    plan.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "target": {"os": "linux", "arch": "aarch64", "python": "3.12", "glibc": "2.28"},
                "wheels": [
                    {
                        "name": "demo-pkg",
                        "version": "0.1.0",
                        "filename": "demo_pkg-0.1.0-py3-none-any.whl",
                        "url": "https://example.invalid/demo_pkg-0.1.0-py3-none-any.whl",
                        "sha256": "a" * 64,
                        "size": 1234,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    prelude.write_text("# noop prelude\n", encoding="utf-8")
    preflight.write_text("print('{}')\n", encoding="utf-8")
    smoke.write_text("print('{\"ok\": true}')\n", encoding="utf-8")

    return profiles.HostProfile(
        name="demo_chip",
        description="Demo test profile",
        device_family="demo",
        stack_id="demo-stack",
        target_arch="aarch64",
        pyproject_file=pyproject,
        lock_file=lock,
        install_plan_file=plan,
        python_build="cpython-3.12.16+20261201",
        uv_version="0.13.9",
        activate_prelude_file=prelude,
        preflight_script_file=preflight,
        smoke_script_file=smoke,
    )


def test_hosts_validate_profile_and_work_root_backward_compatible(tmp_path):
    rec_old = hosts.validate_record("box1", {"address": "192.0.2.1", "devices": [3]})
    assert rec_old == {"address": "192.0.2.1", "devices": [3]}

    rec_new = hosts.validate_record(
        "box2",
        {
            "address": "192.0.2.2",
            "password": "s3cr3t-value",
            "devices": [5, 3],
            "profile": "demo_chip",
            "work_root": "/data/c2kernel/",
        },
    )
    assert rec_new["devices"] == [3, 5]
    assert rec_new["profile"] == "demo_chip"
    assert rec_new["work_root"] == "/data/c2kernel"

    redacted = hosts.redact_record(rec_new)
    assert "password" not in redacted
    assert redacted["profile"] == "demo_chip"
    assert redacted["work_root"] == "/data/c2kernel"
    assert redacted["auth"] == "password"

    for bad_root in ("relative/path", "/", "/data/../etc", "/data/with space", "/data/$evil", "/data;rm"):
        with pytest.raises(ValueError):
            hosts.validate_record("box", {"address": "192.0.2.1", "work_root": bad_root})

    for bad_prof in ("", "-bad", "bad/name", "bad space", "a" * 65):
        with pytest.raises(ValueError):
            hosts.validate_record("box", {"address": "192.0.2.1", "profile": bad_prof})

    # Legacy `lock_dir` is intentionally rejected (not in ALLOWED_FIELDS).
    with pytest.raises(ValueError):
        hosts.validate_record("box", {"address": "192.0.2.1", "lock_dir": "/data/c2kernel/locks"})


def test_host_list_displays_profile_and_work_root(tmp_path, capsys):
    lab = tmp_path / ".c2kernel"
    lab.mkdir(mode=0o700)
    toml_file = lab / "hosts.toml"
    toml_file.write_text(
        '[hosts.box-a]\naddress = "192.0.2.10"\nprofile = "demo_chip"\nwork_root = "/data/c2k"\ndevices = [3]\n',
        encoding="utf-8",
    )
    toml_file.chmod(0o600)

    rc = cli.main(["host", "list", "--lab", str(lab)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "profile=demo_chip" in out
    assert "work_root=/data/c2k" in out

    rc_json = cli.main(["host", "list", "--lab", str(lab), "--json"])
    assert rc_json == 0
    data = json.loads(capsys.readouterr().out)
    assert data["hosts"]["box-a"]["profile"] == "demo_chip"
    assert data["hosts"]["box-a"]["work_root"] == "/data/c2k"


def test_install_plan_validation_rejects_invalid_cases(tmp_path):
    plan = tmp_path / "install-plan.json"

    def _write(obj):
        plan.write_text(json.dumps(obj), encoding="utf-8")

    base = {
        "schema_version": 1,
        "target": {"os": "linux", "arch": "aarch64", "python": "3.12", "glibc": "2.28"},
        "wheels": [
            {
                "name": "Foo_Bar",
                "version": "1.0.0",
                "filename": "foo_bar-1.0.0-py3-none-any.whl",
                "url": "https://example.invalid/foo_bar-1.0.0-py3-none-any.whl",
                "sha256": "b" * 64,
                "size": 100,
            }
        ],
    }
    _write(base)
    loaded = profiles.load_install_plan(plan, expected_arch="aarch64")
    assert loaded.wheels[0].name == "foo-bar"

    # Arch mismatch
    with pytest.raises(ValueError, match="target.arch"):
        profiles.load_install_plan(plan, expected_arch="x86_64")

    # Duplicate normalized name
    dup = json.loads(json.dumps(base))
    dup["wheels"].append(dict(dup["wheels"][0], name="foo-bar"))
    _write(dup)
    with pytest.raises(ValueError, match="duplicate package name"):
        profiles.load_install_plan(plan, expected_arch="aarch64")

    # Non-wheel / unsafe path
    bad_fn = json.loads(json.dumps(base))
    bad_fn["wheels"][0]["filename"] = "../evil.whl"
    _write(bad_fn)
    with pytest.raises(ValueError, match="filename"):
        profiles.load_install_plan(plan, expected_arch="aarch64")

    # Sdist rejected
    sdist = json.loads(json.dumps(base))
    sdist["wheels"][0]["filename"] = "foo-1.0.0.tar.gz"
    _write(sdist)
    with pytest.raises(ValueError, match="filename"):
        profiles.load_install_plan(plan, expected_arch="aarch64")

    # Conflicting digests for identical filename
    conflict = json.loads(json.dumps(base))
    conflict["wheels"].append(
        dict(conflict["wheels"][0], name="other-pkg", sha256="c" * 64)
    )
    _write(conflict)
    with pytest.raises(ValueError, match="Conflicting sha256"):
        profiles.load_install_plan(plan, expected_arch="aarch64")

    # post_sync_overlays: valid canonicalized overlay succeeds; unknown or duplicate overlay rejected!
    ov_ok = json.loads(json.dumps(base))
    ov_ok["post_sync_overlays"] = ["Foo_Bar"]
    _write(ov_ok)
    loaded_ov = profiles.load_install_plan(plan, expected_arch="aarch64")
    assert loaded_ov.post_sync_overlays == ("foo-bar",)

    ov_missing = json.loads(json.dumps(base))
    ov_missing["post_sync_overlays"] = ["nonexistent"]
    _write(ov_missing)
    with pytest.raises(ValueError, match="post_sync_overlays"):
        profiles.load_install_plan(plan, expected_arch="aarch64")

    ov_dup = json.loads(json.dumps(base))
    ov_dup["post_sync_overlays"] = ["foo-bar", "Foo_Bar"]
    _write(ov_dup)
    with pytest.raises(ValueError, match="duplicate"):
        profiles.load_install_plan(plan, expected_arch="aarch64")


def test_recipe_sha256_reacts_to_every_contract_and_resource_change(tmp_path, monkeypatch):
    prof = _write_minimal_profile_files(tmp_path / "p")
    id0 = profiles.resolve_profile_identity(prof)
    assert id0.stack_version == "1.2.3"

    # Contract version change MUST invalidate recipe_sha256.
    monkeypatch.setattr(profiles, "SETUP_CONTRACT_VERSION", "2099-01-01.9")
    id_ver = profiles.resolve_profile_identity(prof)
    assert id_ver.recipe_sha256 != id0.recipe_sha256
    monkeypatch.undo()

    # Changing activate_prelude, smoke, preflight, or install-plan MUST change recipe_sha256.
    for attr in ("activate_prelude_file", "smoke_script_file", "preflight_script_file"):
        path = getattr(prof, attr)
        orig = path.read_text(encoding="utf-8")
        path.write_text(orig + "\n# changed\n", encoding="utf-8")
        assert profiles.resolve_profile_identity(prof).recipe_sha256 != id0.recipe_sha256
        path.write_text(orig, encoding="utf-8")

    occ = tmp_path / "p" / "occupancy.py"
    occ.write_text("print('{}')\n", encoding="utf-8")
    assert profiles.resolve_profile_identity(replace(prof, occupancy_script_file=occ)).recipe_sha256 == id0.recipe_sha256
    assert profiles.resolve_profile_identity(replace(prof, occupancy_script_file=tmp_path / "missing.py")).recipe_sha256 == id0.recipe_sha256

    # Untrusted uv version fails closed.
    with pytest.raises(ValueError, match="trust table"):
        profiles.resolve_profile_identity(replace(prof, uv_version="9.9.9"))

    # Changing visibility_env_vars invalidates recipe_sha256, and forbidden/invalid env vars are rejected.
    id_vis = profiles.resolve_profile_identity(replace(prof, visibility_env_vars=("DEMO_ACCEL_VISIBLE_DEVICES",)))
    assert id_vis.recipe_sha256 != id0.recipe_sha256
    for bad_vars in (("PATH",), ("LD_PRELOAD",), ("C2KERNEL_FOO",), ("bad-name",), ("DUP", "DUP")):
        with pytest.raises(ValueError, match="visibility_env_vars"):
            profiles.resolve_profile_identity(replace(prof, visibility_env_vars=bad_vars))


def test_discover_profiles_empty_and_duplicate_rejection(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(importlib.metadata, "entry_points", lambda group=None: [])
    assert profiles.discover_profiles() == {}
    assert cli.main(["host", "profiles"]) == 0
    assert "No host profiles installed" in capsys.readouterr().out

    prof = _write_minimal_profile_files(tmp_path / "p")

    class _FakeEP:
        def __init__(self, name, obj):
            self.name = name
            self._obj = obj

        def load(self):
            return self._obj

    monkeypatch.setattr(
        importlib.metadata,
        "entry_points",
        lambda group=None: [_FakeEP("demo_chip", prof)],
    )
    id_demo = profiles.resolve_profile_identity(prof)
    assert cli.main(["host", "profiles"]) == 0
    plain_out = capsys.readouterr().out
    assert f"lock_sha256={id_demo.lock_sha256}" in plain_out
    assert f"recipe_sha256={id_demo.recipe_sha256}" in plain_out
    assert cli.main(["host", "profiles", "--json"]) == 0
    json_out = json.loads(capsys.readouterr().out)
    assert json_out["profiles"][0]["device_family"] == "demo"

    monkeypatch.setattr(
        importlib.metadata,
        "entry_points",
        lambda group=None: [_FakeEP("demo_chip", prof), _FakeEP("demo_chip", prof)],
    )
    with pytest.raises(ValueError, match="Duplicate host profile"):
        profiles.discover_profiles()


def test_public_core_and_readme_have_zero_cjk_characters():
    pkg_root = pathlib.Path(__file__).resolve().parent.parent
    core_dir = pkg_root / "src" / "c2kernel"
    cjk_tokens = ("CJK", "IDEOGRAPHIC", "HIRAGANA", "KATAKANA", "HANGUL", "BOPOMOFO", "FULLWIDTH")
    skip_dirs = {".c2kernel", ".venv", "__pycache__", ".pytest_cache", "build", "dist"}

    def _check(label: str, raw: bytes) -> None:
        for ch in raw.decode("utf-8"):
            code = ord(ch)
            if code > 127:
                name = unicodedata.name(ch, "")
                assert not (0x3000 <= code <= 0x303F or any(tok in name for tok in cjk_tokens)), (
                    f"CJK character {ch!r} ({name}) found in public file {label}"
                )

    def _select(rel, is_dir):
        if is_dir:
            return rel.name not in skip_dirs and not rel.name.endswith(".egg-info")
        return rel.suffix in {".py", ".sh"}

    readme = pkg_root / "README.md"
    assert not readme.is_symlink()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(readme, flags), "rb") as stream:
        assert stat.S_ISREG(os.fstat(stream.fileno()).st_mode)
        _check("README.md", stream.read())

    checked = 0
    for rel, _info, stream in remote_exec.regular_tree(core_dir, _select):
        _check(f"src/c2kernel/{rel}", stream.read())
        checked += 1
    assert checked > 0
