"""Standalone Python 3.8+ remote probe payload (non-mutating on persistent host state).

Does not modify persistent configs, software environments, or devices (never
calls `conda env list`, runs child Python with `-B` to suppress `.pyc` writes)
and stays strictly Python 3.8+ stdlib-only with an optional-phase time budget.
"""

import glob
import importlib.metadata
import json
import os
import pathlib
import platform
import select
import shutil
import socket
import subprocess
import sys
import time

EXTRA_PATHS = (
    os.environ.get("PATH", ""),
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/sbin",
    os.path.expanduser("~/.local/bin"),
)
TOOL_SEARCH_PATH = os.pathsep.join(p for p in EXTRA_PATHS if p)

TRACKED_PACKAGES = (
    "torch",
    "torch-npu",
    "triton",
    "triton-ascend",
    "flag-gems",
    "flagtree",
    "tilelang",
    "pypto",
    "kernel-eval",
    "pytest",
    "numpy",
)

DEVICE_PATTERNS = {
    "davinci": "/dev/davinci*",
    "nvidia": "/dev/nvidia*",
    "dri_render": "/dev/dri/renderD*",
    "gcu": "/dev/gcu*",
    "xpu": "/dev/xpu*",
    "kfd": "/dev/kfd",
}

TOOL_VERSION_ARGS = {
    "rsync": ("--version",),
    "tar": ("--version",),
    "git": ("--version",),
    "python3": ("--version",),
    "uv": ("--version",),
    "gcc": ("--version",),
    "g++": ("--version",),
    "cmake": ("--version",),
    "ninja": ("--version",),
    "docker": ("--version",),
}

ACCELERATOR_SPECS = (
    ("npu_smi", "npu-smi", ("info",)),
    ("nvidia_smi", "nvidia-smi", ("--query-gpu=index,name,driver_version,memory.total", "--format=csv,noheader")),
    ("rocm_smi", "rocm-smi", ("--showproductname",)),
)

ASCEND_ENV_KEYS = ("ASCEND_HOME_PATH", "ASCEND_TOOLKIT_HOME", "ASCEND_OPP_PATH", "ASCEND_AICPU_PATH")
ASCEND_COMPILERS = ("bisheng", "ccec", "msprof", "atc")
ASCEND_VERSION_SUFFIXES = (
    "version.cfg",
    "*-linux/ascend_toolkit_install.info",
    "ascend-toolkit/latest/version.cfg",
    "ascend-toolkit/latest/*-linux/ascend_toolkit_install.info",
    "cann*/version.cfg",
    "driver/version.info",
)
ASCEND_ENV_SCRIPT_SUFFIXES = ("set_env.sh", "ascend-toolkit/set_env.sh", "cann*/set_env.sh")
ASCEND_BIN_SUFFIXES = (
    "bin",
    "compiler/ccec_compiler/bin",
    "ascend-toolkit/latest/bin",
    "ascend-toolkit/latest/compiler/ccec_compiler/bin",
)

DEFAULT_BUDGET_SECONDS = 18.0


def safe_read_text(raw, limit=4000):
    try:
        with open(raw, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def run_cmd(argv, timeout=5, max_stdout=4000, max_stderr=1000):
    if timeout <= 0:
        return {"ok": False, "error": "budget_exceeded"}
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    out_buf = bytearray()
    err_buf = bytearray()
    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        out_fd, err_fd = proc.stdout.fileno(), proc.stderr.fileno()
        open_fds = [out_fd, err_fd]
        while open_fds:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            ready, _, _ = select.select(open_fds, [], [], min(remaining, 0.2))
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            for fd in ready:
                chunk = os.read(fd, 4096)
                if not chunk:
                    open_fds.remove(fd)
                elif fd == out_fd and len(out_buf) < max_stdout:
                    out_buf.extend(chunk[: max_stdout - len(out_buf)])
                elif fd == err_fd and len(err_buf) < max_stderr:
                    err_buf.extend(chunk[: max_stderr - len(err_buf)])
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
        for stream in (proc.stdout, proc.stderr):
            if stream and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    if timed_out:
        return {"ok": False, "error": f"timeout (>{timeout:.1f}s)"}
    out = bytes(out_buf).decode("utf-8", errors="replace").strip()
    err = bytes(err_buf).decode("utf-8", errors="replace").strip()
    return {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": out, "stderr": err}


def read_os_release():
    info = {}
    if os.path.isfile("/etc/os-release"):
        for line in safe_read_text("/etc/os-release", 8000).splitlines():
            if "=" in line and not line.startswith("#"):
                key, val = line.split("=", 1)
                info[key.strip()] = val.strip().strip('"')
    return {
        "pretty_name": info.get("PRETTY_NAME"),
        "id": info.get("ID"),
        "version_id": info.get("VERSION_ID"),
    }


def detect_container():
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        return True
    if os.path.isfile("/proc/1/cgroup"):
        text = safe_read_text("/proc/1/cgroup", 8000)
        if any(tok in text for tok in ("docker", "kubepods", "containerd", "lxc")):
            return True
    return False


def mem_total_gib():
    if os.path.isfile("/proc/meminfo"):
        for line in safe_read_text("/proc/meminfo", 4000).splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return round(int(parts[1]) / (1024 * 1024), 2)
    return None


def disk_free():
    result = []
    seen = set()
    for raw in ("/", "/tmp", os.path.expanduser("~"), "/data", "/workspace"):
        if not os.path.exists(raw):
            continue
        try:
            resolved = str(pathlib.Path(raw).resolve())
            if resolved in seen:
                continue
            seen.add(resolved)
            usage = shutil.disk_usage(resolved)
        except OSError:
            continue
        result.append(
            {
                "path": raw,
                "total_gib": round(usage.total / (1024 ** 3), 2),
                "free_gib": round(usage.free / (1024 ** 3), 2),
            }
        )
    return result


def discover_devices():
    found = {}
    for key, pattern in DEVICE_PATTERNS.items():
        items = sorted(glob.glob(pattern))
        if items:
            found[key] = items
    return found


def discover_tools(deadline):
    out = {}
    for name, args in TOOL_VERSION_ARGS.items():
        exe = shutil.which(name, path=TOOL_SEARCH_PATH)
        if not exe:
            out[name] = None
            continue
        rem = min(3.0, deadline - time.monotonic())
        if rem <= 0:
            out[name] = {"path": exe, "ok": None, "version": "", "skipped": "budget_exceeded"}
            continue
        res = run_cmd([exe, *args], timeout=rem)
        if res.get("error") == "budget_exceeded":
            out[name] = {"path": exe, "ok": None, "version": "", "skipped": "budget_exceeded"}
            continue
        line = (res.get("stdout") or res.get("stderr") or "").splitlines()[:1]
        out[name] = {
            "path": exe,
            "ok": bool(res.get("ok")),
            "version": line[0] if line else "",
        }
    scp_exe = shutil.which("scp", path=TOOL_SEARCH_PATH)
    out["scp"] = {"path": scp_exe, "ok": True, "version": ""} if scp_exe else None
    return out


def discover_accelerators(deadline):
    probes = {}
    for key, exe_name, args in ACCELERATOR_SPECS:
        exe = shutil.which(exe_name, path=TOOL_SEARCH_PATH)
        if exe:
            probes[key] = run_cmd([exe, *args], timeout=min(5.0, deadline - time.monotonic()))
    return probes


def discover_ascend():
    roots = []
    for key in ("ASCEND_HOME_PATH", "ASCEND_TOOLKIT_HOME"):
        val = os.environ.get(key)
        if val and os.path.exists(val):
            roots.append(val)
    default_root = "/usr/local/Ascend"
    entries = []
    if os.path.isdir(default_root):
        roots.append(default_root)
        try:
            entries = sorted(os.listdir(default_root))
        except OSError:
            entries = []
    roots = sorted(set(roots))
    if not roots:
        return None
    seen_vf = set()
    version_files = []
    env_scripts = set()
    extra_bins = []
    for root in roots:
        escaped_root = glob.escape(root)
        for suffix in ASCEND_VERSION_SUFFIXES:
            for match in sorted(glob.glob(f"{escaped_root}/{suffix}")):
                if match not in seen_vf and os.path.isfile(match):
                    seen_vf.add(match)
                    version_files.append({"path": match, "content": safe_read_text(match, 1000).strip()})
        for suffix in ASCEND_ENV_SCRIPT_SUFFIXES:
            for match in glob.glob(f"{escaped_root}/{suffix}"):
                if os.path.isfile(match):
                    env_scripts.add(match)
        extra_bins.extend(f"{root}/{suffix}" for suffix in ASCEND_BIN_SUFFIXES)
    search_path = os.pathsep.join(extra_bins + [TOOL_SEARCH_PATH])
    compilers = {name: shutil.which(name, path=search_path) for name in ASCEND_COMPILERS}
    return {
        "env": {k: os.environ.get(k) for k in ASCEND_ENV_KEYS if os.environ.get(k)},
        "roots": roots,
        "entries": entries,
        "env_scripts": sorted(env_scripts),
        "version_files": version_files,
        "compilers": compilers,
    }


def _read_current_packages():
    found = {}
    errors = {}
    for name in TRACKED_PACKAGES:
        try:
            found[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            pass
        except Exception as exc:
            errors[name] = str(exc)
    result = {
        "executable": sys.executable,
        "prefix": sys.prefix,
        "version": platform.python_version(),
        "packages": found,
    }
    if errors:
        result["package_errors"] = errors
    return result


def inspect_python(py_exe, deadline):
    if py_exe == sys.executable:
        return _read_current_packages()
    rem = min(3.0, deadline - time.monotonic())
    if rem <= 0.2:
        return {"executable": py_exe, "skipped": "budget_exceeded"}
    code = (
        "import importlib.metadata, json, platform, sys\n"
        f"pkgs = {TRACKED_PACKAGES!r}\n"
        "found, errors = {}, {}\n"
        "for n in pkgs:\n"
        "    try:\n"
        "        found[n] = importlib.metadata.version(n)\n"
        "    except importlib.metadata.PackageNotFoundError:\n"
        "        pass\n"
        "    except Exception as exc:\n"
        "        errors[n] = str(exc)\n"
        "out = {'executable': sys.executable, 'prefix': sys.prefix, 'version': platform.python_version(), 'packages': found}\n"
        "if errors:\n"
        "    out['package_errors'] = errors\n"
        "print(json.dumps(out))\n"
    )
    res = run_cmd([py_exe, "-B", "-c", code], timeout=rem)
    if res.get("ok") and res.get("stdout"):
        try:
            parsed = json.loads(res["stdout"])
        except json.JSONDecodeError:
            return {"executable": py_exe, "error": "invalid json"}
        if isinstance(parsed, dict):
            return parsed
        return {"executable": py_exe, "error": "invalid json object"}
    return {"executable": py_exe, "error": res.get("stderr") or res.get("error") or "probe failed"}


def _read_conda_env_roots():
    """Read-only discovery of Conda env prefixes without invoking `conda env list`."""
    roots = []
    registry = os.path.expanduser("~/.conda/environments.txt")
    if os.path.isfile(registry):
        for line in safe_read_text(registry, 16000).splitlines():
            entry = line.strip()
            if entry and os.path.isdir(entry):
                roots.append(entry)
    for base in (
        "/opt/conda",
        "/usr/local/miniconda3",
        os.path.expanduser("~/miniconda3"),
        os.path.expanduser("~/anaconda3"),
    ):
        if os.path.isdir(base):
            roots.append(base)
            envs_dir = os.path.join(base, "envs")
            if os.path.isdir(envs_dir):
                try:
                    for name in sorted(os.listdir(envs_dir)):
                        sub = os.path.join(envs_dir, name)
                        if os.path.isdir(sub):
                            roots.append(sub)
                except OSError:
                    pass
    return roots


def discover_python_envs(deadline, max_envs=8):
    candidates = [sys.executable]
    for env_root in _read_conda_env_roots():
        py = os.path.join(env_root, "bin", "python")
        if os.path.isfile(py):
            candidates.append(py)
    seen_keys = set()
    envs = []
    for exe in candidates:
        if len(envs) >= max_envs:
            break
        key = str(pathlib.Path(exe).parent.parent) if exe != sys.executable else sys.prefix
        if key in seen_keys:
            continue
        seen_keys.add(key)
        info = inspect_python(exe, deadline)
        prefix_key = info.get("prefix")
        if prefix_key and prefix_key != key and prefix_key in seen_keys:
            continue
        if prefix_key:
            seen_keys.add(prefix_key)
        envs.append(info)
    return envs


def _safe_section(fn, default):
    try:
        return fn()
    except Exception as exc:
        return {"error": str(exc)} if isinstance(default, dict) else default


def collect(budget_seconds=DEFAULT_BUDGET_SECONDS):
    result = {
        "hostname": socket.gethostname(),
        "user": os.environ.get("USER") or run_cmd(["id", "-un"], timeout=2).get("stdout"),
        "uname": {
            "sysname": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "os_release": _safe_section(read_os_release, {}),
        "in_container": _safe_section(detect_container, False),
        "cpu_count": os.cpu_count(),
        "mem_total_gib": _safe_section(mem_total_gib, None),
        "disks": _safe_section(disk_free, []),
        "devices": _safe_section(discover_devices, {}),
        "ascend": _safe_section(discover_ascend, None),
    }
    # Start the optional external-command & extra-interpreter budget AFTER fast local metadata collection.
    deadline = time.monotonic() + budget_seconds
    result["accelerators"] = _safe_section(lambda: discover_accelerators(deadline), {})
    result["tools"] = _safe_section(lambda: discover_tools(deadline), {})
    result["python_envs"] = _safe_section(lambda: discover_python_envs(deadline), [])
    return result


if __name__ == "__main__":
    print(json.dumps(collect(), ensure_ascii=False))
