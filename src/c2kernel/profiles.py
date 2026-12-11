"""Host setup plugin contract (`c2kernel.hosts`), bootstrap trust tables, and offline recipe identity."""

from dataclasses import dataclass
import hashlib
import importlib.metadata
import json
import pathlib
import re
import tomllib
from typing import Any

from c2kernel import hosts

SETUP_CONTRACT_VERSION = "2026-12-03.1"
ENTRY_POINT_GROUP = "c2kernel.hosts"
INSTALL_PLAN_SCHEMA_VERSION = 1

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CANON_SEP_RE = re.compile(r"[-_.]+")
_SUPPORTED_ARCHES = frozenset({"aarch64", "x86_64"})
_FORBIDDEN_VISIBILITY_VARS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "IFS",
        "ENV",
        "BASH_ENV",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "TMPDIR",
        "UV_CACHE_DIR",
        "UV_CONFIG_FILE",
    }
)


@dataclass(frozen=True)
class BootstrapUvArtifact:
    version: str
    arch: str
    filename: str
    url: str
    size: int
    sha256: str
    binary_member: str
    binary_size: int
    binary_sha256: str


@dataclass(frozen=True)
class BootstrapPythonArtifact:
    python_build: str
    arch: str
    filename: str
    url: str
    size: int
    sha256: str
    python_relpath: str = "python/bin/python3"


@dataclass(frozen=True)
class WheelSpec:
    name: str
    version: str
    filename: str
    url: str
    sha256: str
    size: int


@dataclass(frozen=True)
class InstallPlan:
    schema_version: int
    target_os: str
    target_arch: str
    target_python: str
    target_glibc: str
    wheels: tuple[WheelSpec, ...]
    post_sync_overlays: tuple[str, ...] = ()


@dataclass(frozen=True)
class HostProfile:
    name: str
    description: str
    device_family: str
    stack_id: str
    target_arch: str
    pyproject_file: pathlib.Path
    lock_file: pathlib.Path
    install_plan_file: pathlib.Path
    python_build: str
    uv_version: str
    activate_prelude_file: pathlib.Path
    preflight_script_file: pathlib.Path
    smoke_script_file: pathlib.Path
    visibility_env_vars: tuple[str, ...] = ()
    report_schema_keys: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = ()
    occupancy_script_file: pathlib.Path | None = None


@dataclass(frozen=True)
class ProfileIdentity:
    profile: HostProfile
    stack_version: str
    uv_artifact: BootstrapUvArtifact
    python_artifact: BootstrapPythonArtifact
    install_plan: InstallPlan
    lock_sha256: str
    recipe_sha256: str
    pyproject_text: str
    lock_text: str
    install_plan_text: str
    activate_prelude_text: str
    preflight_script_text: str
    smoke_script_text: str


# Reviewed static musl Linux uv wheels (verified against PyPI digests and extracted ELF binary SHA-256).
UV_TRUST_TABLE: dict[tuple[str, str], BootstrapUvArtifact] = {
    ("0.13.9", "aarch64"): BootstrapUvArtifact(
        version="0.13.9",
        arch="aarch64",
        filename="uv-0.13.9-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64.whl",
        url=(
            "https://files.pythonhosted.org/packages/57/15/"
            "94b6cd62ac3ff6550288328e8035288875197cbc183f51554b266a69877b/"
            "uv-0.13.9-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64.whl"
        ),
        size=18026789,
        sha256="5435c5ce14a56431208ca0996416d310f1598e8c2c8ba707688985a16bb82dbe",
        binary_member="uv-0.13.9.data/scripts/uv",
        binary_size=35584104,
        binary_sha256="bbecb5ac518030bb5e84f1999c577228460192832ac24a92bd772735682979f4",
    ),
    ("0.13.9", "x86_64"): BootstrapUvArtifact(
        version="0.13.9",
        arch="x86_64",
        filename="uv-0.13.9-py3-none-musllinux_1_1_x86_64.whl",
        url=(
            "https://files.pythonhosted.org/packages/fe/fe/"
            "794884de0efd3ac77a427cab21aa72c0483e100c55a42cd5cbb02c141b84/"
            "uv-0.13.9-py3-none-musllinux_1_1_x86_64.whl"
        ),
        size=19295638,
        sha256="2c45530751517d6c3bbc69a19473f6effe47cce047bede01ffd8af7ea7b36b25",
        binary_member="uv-0.13.9.data/scripts/uv",
        binary_size=44198984,
        binary_sha256="edbfb9a3d00dc84148e6691cd8740781fdc32db6505d7ef88ba6c3e569d5bec9",
    ),
}

# Reviewed python-build-standalone install_only_stripped Linux glibc archives (verified against official SHA256SUMS).
PYTHON_TRUST_TABLE: dict[tuple[str, str], BootstrapPythonArtifact] = {
    ("cpython-3.12.16+20261201", "aarch64"): BootstrapPythonArtifact(
        python_build="cpython-3.12.16+20261201",
        arch="aarch64",
        filename="cpython-3.12.16+20261201-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz",
        url=(
            "https://github.com/astral-sh/python-build-standalone/releases/download/20261201/"
            "cpython-3.12.16%2B20261201-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz"
        ),
        size=29468926,
        sha256="75e8448caee1ad84d8ed3b923e7f48046da746b5f944acc9ff0834b5d27d4f67",
    ),
    ("cpython-3.12.16+20261201", "x86_64"): BootstrapPythonArtifact(
        python_build="cpython-3.12.16+20261201",
        arch="x86_64",
        filename="cpython-3.12.16+20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
        url=(
            "https://github.com/astral-sh/python-build-standalone/releases/download/20261201/"
            "cpython-3.12.16%2B20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
        ),
        size=34760539,
        sha256="9c494efad4224aa6f6ed2e0083ff26abd2a743c6698451fd99758974b453a617",
    ),
}


def canonicalize_dist_name(name: str) -> str:
    return _CANON_SEP_RE.sub("-", name).lower()


def _require_identifier(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"{label} must be a valid identifier (matching {_IDENTIFIER_RE.pattern})")
    return value


def _require_existing_file(path: Any, label: str) -> pathlib.Path:
    if not isinstance(path, pathlib.Path):
        raise ValueError(f"{label} must be a pathlib.Path")
    if not path.is_file():
        raise ValueError(f"{label} does not exist or is not a regular file: {path}")
    return path


def _hash_length_delimited(items: list[tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    for key, payload in items:
        key_bytes = key.encode("utf-8")
        digest.update(f"{len(key_bytes)}:".encode("ascii"))
        digest.update(key_bytes)
        digest.update(f":{len(payload)}:".encode("ascii"))
        digest.update(payload)
        digest.update(b"\n")
    return digest.hexdigest()


def validate_visibility_env_vars(raw: Any, label: str = "visibility_env_vars") -> tuple[str, ...]:
    """Validate profile-declared accelerator visibility environment variable names."""
    if not isinstance(raw, (tuple, list)):
        raise ValueError(f"{label} must be a tuple or list of environment variable names")
    validated: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not _ENV_VAR_RE.fullmatch(item):
            raise ValueError(f"{label} contains an invalid environment variable name: {item!r}")
        if item in _FORBIDDEN_VISIBILITY_VARS or item.startswith("C2KERNEL_"):
            raise ValueError(f"{label} must not declare reserved or sensitive environment variable: {item!r}")
        if item in seen:
            raise ValueError(f"{label} contains duplicate environment variable: {item!r}")
        seen.add(item)
        validated.append(item)
    return tuple(validated)


def parse_install_plan_bytes(
    raw_bytes: bytes, *, expected_arch: str, source_label: str = "install-plan.json"
) -> InstallPlan:
    """Parse and strictly validate a target-specific pure-binary wheel install plan from bytes."""
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot parse install-plan.json ({source_label}): {error}") from None

    if not isinstance(raw, dict):
        raise ValueError(f"install-plan.json top level must be a JSON object: {source_label}")
    extra_top = set(raw) - {"schema_version", "target", "wheels", "post_sync_overlays"}
    if extra_top:
        raise ValueError(f"install-plan.json has unknown top-level field(s): {sorted(extra_top)}")
    if raw.get("schema_version") != INSTALL_PLAN_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported install-plan.json schema_version={raw.get('schema_version')!r} (expected {INSTALL_PLAN_SCHEMA_VERSION})"
        )

    target = raw.get("target")
    if not isinstance(target, dict):
        raise ValueError("install-plan.json is missing a target object")
    target_os = target.get("os")
    target_arch = target.get("arch")
    target_python = target.get("python")
    target_glibc = target.get("glibc")
    if target_os != "linux":
        raise ValueError(f"install-plan.json target.os only supports 'linux', got {target_os!r}")
    if target_arch != expected_arch:
        raise ValueError(f"install-plan.json target.arch={target_arch!r} does not match profile target_arch={expected_arch!r}")
    if not isinstance(target_python, str) or not re.fullmatch(r"3\.\d+", target_python):
        raise ValueError(f"Invalid install-plan.json target.python: {target_python!r}")
    if not isinstance(target_glibc, str) or not re.fullmatch(r"2\.\d+", target_glibc):
        raise ValueError(f"Invalid install-plan.json target.glibc: {target_glibc!r}")

    raw_wheels = raw.get("wheels")
    if not isinstance(raw_wheels, list) or not raw_wheels:
        raise ValueError("install-plan.json wheels must be a non-empty list")

    seen_names: set[str] = set()
    seen_filenames: dict[str, str] = {}
    wheels: list[WheelSpec] = []
    for entry in raw_wheels:
        if not isinstance(entry, dict):
            raise ValueError("Each wheel entry in install-plan.json must be an object")
        extra_keys = set(entry) - {"name", "version", "filename", "url", "sha256", "size"}
        if extra_keys:
            raise ValueError(f"install-plan.json wheel entry has unknown field(s): {sorted(extra_keys)}")
        name = entry.get("name")
        version = entry.get("version")
        filename = entry.get("filename")
        url = entry.get("url")
        sha256 = entry.get("sha256")
        size = entry.get("size")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"Wheel entry is missing a valid name: {entry!r}")
        canon = canonicalize_dist_name(name)
        if canon in seen_names:
            raise ValueError(f"install-plan.json contains duplicate package name: {canon}")
        seen_names.add(canon)
        if not isinstance(version, str) or not version.strip() or any(ch.isspace() for ch in version):
            raise ValueError(f"Invalid version for wheel {canon}: {version!r}")
        if (
            not isinstance(filename, str)
            or not filename.endswith(".whl")
            or "/" in filename
            or "\\" in filename
            or filename.startswith(".")
            or any(ch.isspace() or ord(ch) < 32 for ch in filename)
        ):
            raise ValueError(f"Invalid filename for wheel {canon}: {filename!r}")
        if not isinstance(url, str) or not (url.startswith("https://") or url.startswith("http://")):
            raise ValueError(f"Invalid url for wheel {canon}: {url!r}")
        if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
            raise ValueError(f"Invalid sha256 for wheel {canon}: {sha256!r}")
        if type(size) is not int or size <= 0:
            raise ValueError(f"Wheel {canon} size must be a positive integer: {size!r}")
        prev = seen_filenames.get(filename)
        if prev is not None and prev != sha256:
            raise ValueError(f"Conflicting sha256 for wheel filename {filename} in install-plan.json")
        seen_filenames[filename] = sha256
        wheels.append(
            WheelSpec(
                name=canon,
                version=version,
                filename=filename,
                url=url,
                sha256=sha256,
                size=size,
            )
        )

    raw_overlays = raw.get("post_sync_overlays", [])
    if not isinstance(raw_overlays, list):
        raise ValueError("install-plan.json post_sync_overlays must be a list")
    overlays: list[str] = []
    seen_overlays: set[str] = set()
    for ov_name in raw_overlays:
        if not isinstance(ov_name, str) or not ov_name.strip():
            raise ValueError(f"post_sync_overlays contains an invalid package name: {ov_name!r}")
        canon_ov = canonicalize_dist_name(ov_name)
        if canon_ov not in seen_names:
            raise ValueError(f"Package in post_sync_overlays is not listed in wheels: {canon_ov}")
        if canon_ov in seen_overlays:
            raise ValueError(f"post_sync_overlays contains duplicate package name: {canon_ov}")
        seen_overlays.add(canon_ov)
        overlays.append(canon_ov)

    wheels.sort(key=lambda w: w.name)
    return InstallPlan(
        schema_version=INSTALL_PLAN_SCHEMA_VERSION,
        target_os=target_os,
        target_arch=target_arch,
        target_python=target_python,
        target_glibc=target_glibc,
        wheels=tuple(wheels),
        post_sync_overlays=tuple(overlays),
    )


def load_install_plan(plan_file: pathlib.Path, *, expected_arch: str) -> InstallPlan:
    """Parse and strictly validate a target-specific pure-binary wheel install plan from disk."""
    try:
        raw_bytes = plan_file.read_bytes()
    except OSError as error:
        raise ValueError(f"Cannot read install-plan.json ({plan_file}): {error}") from None
    return parse_install_plan_bytes(raw_bytes, expected_arch=expected_arch, source_label=str(plan_file))


def resolve_profile_identity(
    profile: HostProfile,
    *,
    uv_trust_table: dict[tuple[str, str], BootstrapUvArtifact] | None = None,
    python_trust_table: dict[tuple[str, str], BootstrapPythonArtifact] | None = None,
) -> ProfileIdentity:
    """Validate a `HostProfile`, resolve trusted bootstrap artifacts, and compute offline digests."""
    if not isinstance(profile, HostProfile):
        raise ValueError(f"Profile plugin must be a HostProfile instance, got {type(profile).__name__}")

    hosts.validate_profile_name(profile.name, "HostProfile")
    _require_identifier(profile.device_family, "HostProfile.device_family")
    _require_identifier(profile.stack_id, "HostProfile.stack_id")
    if not isinstance(profile.description, str) or not profile.description.strip():
        raise ValueError("HostProfile.description must not be empty")
    if profile.target_arch not in _SUPPORTED_ARCHES:
        raise ValueError(f"Unsupported target_arch: {profile.target_arch!r} (supported: {sorted(_SUPPORTED_ARCHES)})")
    visibility_vars = validate_visibility_env_vars(profile.visibility_env_vars, "HostProfile.visibility_env_vars")
    for entry in profile.report_schema_keys:
        if (
            not isinstance(entry, tuple)
            or len(entry) != 2
            or not isinstance(entry[0], tuple)
            or not entry[0]
            or entry[0][0] not in ("host_facts", "tools", "smoke_isolation", "smoke_device")
            or not all(isinstance(seg, str) and seg for seg in entry[0])
            or not isinstance(entry[1], tuple)
            or not all(isinstance(k, str) and k for k in entry[1])
        ):
            raise ValueError(f"HostProfile.report_schema_keys contains an invalid entry: {entry!r}")

    pyproject_path = _require_existing_file(profile.pyproject_file, "pyproject_file")
    lock_path = _require_existing_file(profile.lock_file, "lock_file")
    plan_path = _require_existing_file(profile.install_plan_file, "install_plan_file")
    prelude_path = _require_existing_file(profile.activate_prelude_file, "activate_prelude_file")
    preflight_path = _require_existing_file(profile.preflight_script_file, "preflight_script_file")
    smoke_path = _require_existing_file(profile.smoke_script_file, "smoke_script_file")

    uv_table = UV_TRUST_TABLE if uv_trust_table is None else uv_trust_table
    py_table = PYTHON_TRUST_TABLE if python_trust_table is None else python_trust_table

    uv_key = (profile.uv_version, profile.target_arch)
    if uv_key not in uv_table:
        raise ValueError(f"uv version/arch is not in the built-in SHA-256 trust table: {uv_key}")
    py_key = (profile.python_build, profile.target_arch)
    if py_key not in py_table:
        raise ValueError(f"python_build/arch is not in the built-in SHA-256 trust table: {py_key}")

    uv_artifact = uv_table[uv_key]
    python_artifact = py_table[py_key]

    # Single read snapshot: parse, hash, and transmit the exact same bytes (zero post-discovery TOCTOU).
    pyproject_bytes = pyproject_path.read_bytes()
    lock_bytes = lock_path.read_bytes()
    plan_bytes = plan_path.read_bytes()
    prelude_bytes = prelude_path.read_bytes()
    preflight_bytes = preflight_path.read_bytes()
    smoke_bytes = smoke_path.read_bytes()

    try:
        pyproject_text = pyproject_bytes.decode("utf-8")
        lock_text = lock_bytes.decode("utf-8")
        install_plan_text = plan_bytes.decode("utf-8")
        activate_prelude_text = prelude_bytes.decode("utf-8")
        preflight_script_text = preflight_bytes.decode("utf-8")
        smoke_script_text = smoke_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"Profile resource files must be valid UTF-8: {error}") from None

    try:
        pyproject_data = tomllib.loads(pyproject_text)
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"Failed to parse stack pyproject.toml ({pyproject_path}): {error}") from None

    project_table = pyproject_data.get("project")
    stack_version = project_table.get("version") if isinstance(project_table, dict) else None
    if not isinstance(stack_version, str) or not stack_version.strip():
        raise ValueError(f"Stack pyproject.toml is missing [project].version: {pyproject_path}")

    install_plan = parse_install_plan_bytes(
        plan_bytes, expected_arch=profile.target_arch, source_label=str(plan_path)
    )

    lock_sha256 = _hash_length_delimited(
        [
            ("pyproject.toml", pyproject_bytes),
            ("uv.lock", lock_bytes),
        ]
    )
    recipe_sha256 = _hash_length_delimited(
        [
            ("setup_contract_version", SETUP_CONTRACT_VERSION.encode("utf-8")),
            ("profile_name", profile.name.encode("utf-8")),
            ("device_family", profile.device_family.encode("utf-8")),
            ("stack_id", profile.stack_id.encode("utf-8")),
            ("stack_version", stack_version.encode("utf-8")),
            ("target_arch", profile.target_arch.encode("utf-8")),
            ("visibility_env_vars", "\n".join(sorted(visibility_vars)).encode("utf-8")),
            ("python_build", profile.python_build.encode("utf-8")),
            ("python_archive_sha256", python_artifact.sha256.encode("utf-8")),
            ("uv_version", profile.uv_version.encode("utf-8")),
            ("uv_wheel_sha256", uv_artifact.sha256.encode("utf-8")),
            ("uv_binary_sha256", uv_artifact.binary_sha256.encode("utf-8")),
            ("pyproject.toml", pyproject_bytes),
            ("uv.lock", lock_bytes),
            ("install-plan.json", plan_bytes),
            ("activate_prelude.sh", prelude_bytes),
            ("preflight.py", preflight_bytes),
            ("smoke.py", smoke_bytes),
        ]
    )
    return ProfileIdentity(
        profile=profile,
        stack_version=stack_version,
        uv_artifact=uv_artifact,
        python_artifact=python_artifact,
        install_plan=install_plan,
        lock_sha256=lock_sha256,
        recipe_sha256=recipe_sha256,
        pyproject_text=pyproject_text,
        lock_text=lock_text,
        install_plan_text=install_plan_text,
        activate_prelude_text=activate_prelude_text,
        preflight_script_text=preflight_script_text,
        smoke_script_text=smoke_script_text,
    )


def discover_profiles() -> dict[str, ProfileIdentity]:
    """Discover and validate all installed `c2kernel.hosts` entry points (pure offline)."""
    eps = list(importlib.metadata.entry_points(group=ENTRY_POINT_GROUP))
    discovered: dict[str, ProfileIdentity] = {}
    for ep in eps:
        hosts.validate_profile_name(ep.name, f"entry point {ENTRY_POINT_GROUP}")
        if ep.name in discovered:
            raise ValueError(f"Duplicate host profile plugin entry point: {ep.name}")
        loaded = ep.load()
        if callable(loaded) and not isinstance(loaded, HostProfile):
            loaded = loaded()
        identity = resolve_profile_identity(loaded)
        if identity.profile.name != ep.name:
            raise ValueError(
                f"Entry point name {ep.name!r} does not match HostProfile.name={identity.profile.name!r}"
            )
        discovered[ep.name] = identity
    return dict(sorted(discovered.items()))


def get_profile(name: str) -> ProfileIdentity:
    hosts.validate_profile_name(name, "profile")
    all_profiles = discover_profiles()
    if name not in all_profiles:
        available = sorted(all_profiles)
        raise ValueError(f"Installed host profile not found: {name} (installed: {available})")
    return all_profiles[name]


def summarize_identity(identity: ProfileIdentity) -> dict[str, Any]:
    return {
        "profile": identity.profile.name,
        "description": identity.profile.description,
        "device_family": identity.profile.device_family,
        "stack_id": identity.profile.stack_id,
        "stack_version": identity.stack_version,
        "target_arch": identity.profile.target_arch,
        "python_build": identity.profile.python_build,
        "uv_version": identity.profile.uv_version,
        "wheel_count": len(identity.install_plan.wheels),
        "post_sync_overlays": list(identity.install_plan.post_sync_overlays),
        "visibility_env_vars": list(identity.profile.visibility_env_vars),
        "lock_sha256": identity.lock_sha256,
        "recipe_sha256": identity.recipe_sha256,
    }


def load_occupancy_script(profile: HostProfile) -> str:
    """Load and UTF-8-validate optional `occupancy_script_file` only when execution requires it."""
    if profile.occupancy_script_file is None:
        raise ValueError(f"Host profile {profile.name!r} does not declare occupancy_script_file")
    path = _require_existing_file(profile.occupancy_script_file, "occupancy_script_file")
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"occupancy_script_file must be valid UTF-8: {error}") from None


if __name__ == "__main__":
    from c2kernel import profiles as _profiles

    print(
        json.dumps(
            [_profiles.summarize_identity(v) for v in _profiles.discover_profiles().values()],
            ensure_ascii=False,
            indent=2,
        )
    )
