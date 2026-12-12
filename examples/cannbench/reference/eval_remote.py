"""Evaluate a candidate directory over SSH against a pinned upstream cann-bench checkout."""

import argparse
import io
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile

from c2kernel import exec_runner, hosts, probe, problem, remote_exec, transport

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
RANGE_RE = re.compile(r"^[1-9]\d*-[1-9]\d*$")
DEFAULT_COMMIT = "2111d82d9251d36d0600a2426297a82ade5ef4c6"

_REMOTE_BOOT = (
    'se="$1"; case "$se" in "~/"*) se="$HOME/${se#"~/"}" ;; esac; '
    'if [ -n "$se" ]; then . "$se" >/dev/null 2>&1 || exit 1; '
    'elif [ -z "${ASCEND_HOME_PATH:-}" ] && [ -f /usr/local/Ascend/ascend-toolkit/set_env.sh ]; then '
    '. /usr/local/Ascend/ascend-toolkit/set_env.sh >/dev/null 2>&1; fi; '
    'py="$2"; case "$py" in "~/"*) py="$HOME/${py#"~/"}" ;; esac; '
    'exec "$py" -B -c "$3"'
)

_REMOTE_SCRIPT = r'''
import importlib.util, io, json, math, os, re, shutil, stat, subprocess, sys, sysconfig, tarfile, tempfile
from pathlib import Path, PurePosixPath

REPORT_RE = re.compile(r"^cann_(?:compile_failed|correctness|performance|final)_eval_\d{8}_\d{6}\.(?:json|md)$")
TRACKED = ("VERSION", "tasks", "src/kernel_eval", "src/cann_bench_utils")


def _verify_upstream(raw_dir, expected_commit):
    upstream = Path(os.path.expanduser(raw_dir)).resolve(strict=True)
    head = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True, stderr=subprocess.STDOUT).strip()
    if head != expected_commit:
        raise ValueError(f"remote cann-bench HEAD is {head}, expected {expected_commit}")
    dirty = subprocess.check_output(
        ["git", "-C", str(upstream), "status", "--porcelain", "--untracked-files=all", "--",
         *TRACKED, ":(exclude)**/__pycache__/**", ":(exclude)**/*.pyc"],
        text=True, stderr=subprocess.STDOUT,
    ).strip()
    if dirty or not all((upstream / rel).exists() for rel in TRACKED):
        raise ValueError("remote cann-bench checkout is dirty or incomplete under benchmark paths")
    wheels = sorted((upstream / "src/cann_bench_utils/dist").glob("cann_bench_utils-*.whl"))
    if len(wheels) != 1:
        raise ValueError("expected one prebuilt wheel in src/cann_bench_utils/dist (run bash src/cann_bench_utils/build.sh)")
    return upstream, wheels[0]


def _prepare_overlay(work, upstream, utils_wheel, device):
    has_pip = importlib.util.find_spec("pip") is not None
    overlay = work / "overlay-venv"
    subprocess.run([sys.executable, "-m", "venv", *(["--without-pip"] if has_pip else []), str(overlay)],
                   check=True, capture_output=True, text=True)
    base_sites = list(dict.fromkeys((sysconfig.get_path("purelib"), sysconfig.get_path("platlib"))))
    overlay_site = overlay / Path(base_sites[0]).relative_to(sys.prefix)
    overlay_site.mkdir(parents=True, exist_ok=True)
    pth_lines = "".join(f"import site; site.addsitedir({site_dir!r})\n" for site_dir in base_sites)
    (overlay_site / "_c2kernel_base.pth").write_text(pth_lines)
    if has_pip:
        shim = overlay / "bin/pip"
        shim.write_text('#!/bin/sh\nexec "$(dirname "$0")/python" -m pip "$@"\n')
        shim.chmod(0o700)
    (work / "opp").mkdir()
    base_env = {k: v for k, v in os.environ.items() if not k.startswith(("CANN_BENCH_", "PIP_", "SSH_"))}
    py_path = str(upstream / "src") + (":" + base_env["PYTHONPATH"] if base_env.get("PYTHONPATH") else "")
    env = dict(base_env, VIRTUAL_ENV=str(overlay), PATH=f"{overlay / 'bin'}:{base_env.get('PATH', '')}",
               PYTHONPATH=py_path, MC2_OPP_INSTALL_ROOT=str(work / "opp"),
               ASCEND_RT_VISIBLE_DEVICES=str(device), BENCH_DEVICE_VISIBILITY=str(device),
               PIP_NO_INDEX="1", PIP_NO_BUILD_ISOLATION="0", PIP_CONFIG_FILE=os.devnull, PYTHONDONTWRITEBYTECODE="1")
    py = str(overlay / "bin/python")
    subprocess.run([py, "-m", "pip", "install", "--ignore-installed", "--no-deps", str(utils_wheel)],
                   env=env, check=True, capture_output=True, text=True)
    prov = (
        "from importlib import metadata; import json, sys; from pathlib import Path; "
        "import kernel_eval.staged_eval as e, cann_bench_utils as u; "
        "from cann_bench_utils import cann_bench_warmup, cann_bench_cache_clean\n"
        f"if not Path(e.__file__).resolve().is_relative_to(Path({str(upstream / 'src')!r}).resolve()):\n"
        "    raise ImportError('unexpected kernel_eval location')\n"
        "if not Path(u.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):\n"
        "    raise ImportError('unexpected cann_bench_utils location')\n"
        "pkgs = {}\n"
        "for d in ('torch-npu', 'triton-ascend', 'triton'):\n"
        "    try:\n"
        "        pkgs[d] = metadata.version(d)\n"
        "    except metadata.PackageNotFoundError:\n"
        "        pass\n"
        "print(json.dumps(pkgs))"
    )
    chk = subprocess.run([py, "-B", "-c", prov], env=env, check=True, capture_output=True, text=True)
    return py, env, json.loads(chk.stdout)


def _single_regular_file(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1


def _collect_evidence(work):
    blobs = {}
    cand = work / "candidate"
    if not cand.is_symlink() and _single_regular_file(cand / "_compile.log"):
        blobs["build/_compile.log"] = (cand / "_compile.log").read_bytes()
    reports = work / "reports"
    if reports.is_dir() and not reports.is_symlink():
        for p in sorted(reports.iterdir()):
            if REPORT_RE.fullmatch(p.name) and _single_regular_file(p):
                blobs[f"reports/{p.name}"] = p.read_bytes()
        prof = reports / "prof_data"
        if prof.is_dir() and not prof.is_symlink():
            for p in sorted(prof.rglob("*.csv")):
                rel = p.relative_to(reports)
                if any((reports / parent).is_symlink() for parent in rel.parents if str(parent) != "."):
                    continue
                if _single_regular_file(p) and (
                    p.name in ("kernel_details.csv", "api_statistic.csv") or p.match("op_summary_*.csv")
                ):
                    blobs[rel.as_posix()] = p.read_bytes()
    return blobs


def _classify(blobs, rc, operator, commit, extra_pkgs=None):
    final_data, any_env, detail = None, None, None
    for key in sorted(k for k in blobs if k.startswith("reports/") and k.endswith(".json")):
        try:
            data = json.loads(blobs[key].decode("utf-8", errors="replace"))
        except ValueError:
            return {"status": "infra_error", "error": f"malformed JSON in {key}"}
        if not isinstance(data, dict) or not isinstance(data.get("summary", {}), dict):
            return {"status": "infra_error", "error": f"invalid report structure in {key}"}
        if data["summary"].get("score_valid") is False:
            return {"status": "infra_error", "error": f"upstream marked score_valid=false in {key}"}
        env_b = data.get("setup_info", {}).get("environment")
        if isinstance(env_b, dict) and env_b.get("npu") and env_b.get("cann"):
            scalars = (str, int, float, bool, type(None))
            any_env = {k: env_b[k] for k in sorted(env_b) if isinstance(env_b[k], scalars)}
        for row in data.get("operators", []):
            if isinstance(row, dict) and row.get("compilation_error"):
                detail = str(row["compilation_error"])[:400]
        if data.get("result_stage") == "final":
            if final_data is not None:
                return {"status": "infra_error", "error": "multiple final evaluation reports found"}
            final_data = data
    env_facts = dict(any_env, packages=dict(extra_pkgs or {}), upstream_commit=commit) if any_env else None
    if rc == 0:
        if final_data is None:
            return {"status": "infra_error", "error": "staged_eval exited 0 without a final report"}
        summary, score, total = final_data["summary"], final_data.get("overall_score"), final_data.get("total_cases")
        matches = [r for r in final_data.get("operators", []) if isinstance(r, dict) and r.get("operator") == operator]
        if not (type(total) is int and total > 0 and final_data.get("contains_performance") is True
                and summary.get("score_valid") is True and type(score) in (int, float) and math.isfinite(score)
                and len(matches) == 1 and type(matches[0].get("avg_speedup")) in (int, float)):
            return {"status": "infra_error", "error": "final report is incomplete or missing operator metrics"}
        metrics = {"overall_score": score, "avg_speedup": matches[0]["avg_speedup"],
                   "passed_cases": final_data.get("passed_cases", 0), "total_cases": total,
                   "pass_rate": summary.get("pass_rate", 0.0)}
        return dict(status="passed", metrics=metrics, **({"env_facts": env_facts} if env_facts else {}))
    return dict(status="eval_failed", error=detail or f"staged_eval exited with status {rc}",
                **({"env_facts": env_facts} if env_facts else {}))


def main():
    req = json.loads(sys.stdin.buffer.readline())
    work = Path(tempfile.mkdtemp(prefix="c2kernel-eval-"))
    blobs = {}
    try:
        if not req["check_only"]:
            raw_tar = sys.stdin.buffer.read(req["archive_size"])
            if len(raw_tar) != req["archive_size"]:
                raise ValueError("incomplete candidate archive stream")
            cand = work / "candidate"
            cand.mkdir(mode=0o700)
            with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:gz") as tf:
                for item in tf:
                    rel = PurePosixPath(item.name)
                    if not rel.parts or rel.is_absolute() or ".." in rel.parts or str(rel) != item.name or not item.isreg():
                        raise ValueError(f"invalid candidate archive member: {item.name!r}")
                    dst = cand / str(rel)
                    dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    dst.write_bytes(tf.extractfile(item).read())
                    dst.chmod(0o700 if item.mode & 0o111 else 0o600)
        upstream, wheel = _verify_upstream(req["upstream_dir"], req["upstream_commit"])
        py, env, overlay_pkgs = _prepare_overlay(work, upstream, wheel, req["device"])
        if req["check_only"]:
            npu_check = (
                "import sys, torch, torch_npu\n"
                "if torch.npu.device_count() == 0:\n"
                f"    sys.exit('No visible NPU for device {req['device']}; check the logical index inside the SSH session')"
            )
            probe = subprocess.run([py, "-B", "-c", npu_check], env=env, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, text=True)
            if probe.returncode:
                raise RuntimeError(probe.stderr.strip()[-600:] or f"NPU check exited {probe.returncode}")
            reply = {"status": "ok", "upstream_commit": req["upstream_commit"], "packages": overlay_pkgs}
        else:
            (work / "reports").mkdir()
            cmd = [py, "-B", "-m", "kernel_eval.staged_eval", "--device", "npu", "--device-id", "0",
                   "--reports-dir", str(work / "reports"), "--source-dir", str(work / "candidate"),
                   "--task-dir", str(upstream / "tasks"), "--operator", req["operator"],
                   "--repeat", str(req["repeat"]), "--build-timeout", str(req["build_timeout"])]
            if req.get("case_id_range"):
                cmd.extend(["--case-id-range", req["case_id_range"]])
            proc = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True)
            for out in (proc.stdout, proc.stderr):
                if out:
                    sys.stderr.write(out[-4000:])
            blobs = _collect_evidence(work)
            reply = _classify(blobs, proc.returncode, req["operator"], req["upstream_commit"], overlay_pkgs)
    except Exception as error:
        parts = [ (v.decode("utf-8", "replace") if isinstance(v, bytes) else v).strip()
                  for a in ("stderr", "output") if (v := getattr(error, a, None)) and str(v).strip() ]
        reply = {"status": "infra_error", "error": ("\n".join(parts) or str(error)).strip()[:600]}
    finally:
        for r, _, _ in os.walk(work, followlinks=False):
            try:
                os.chmod(r, 0o700)
            except OSError:
                pass
        shutil.rmtree(work, ignore_errors=True)
    buf = io.BytesIO()
    if blobs:
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, raw in sorted(blobs.items()):
                ti = tarfile.TarInfo(name); ti.size = len(raw); ti.mode = 0o600
                tf.addfile(ti, io.BytesIO(raw))
    arch = buf.getvalue()
    reply["archive_bytes"] = len(arch)
    sys.stdout.buffer.write(json.dumps(reply).encode("utf-8") + b"\n" + arch)


main()
'''


def _pos_int(raw):
    val = int(raw)
    if val <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return val


def _commit(raw):
    if not COMMIT_RE.fullmatch(raw):
        raise argparse.ArgumentTypeError("expected a 40-character lowercase hex commit SHA")
    return raw


def _case_range(raw):
    if not RANGE_RE.fullmatch(raw) or int(raw.split("-")[0]) > int(raw.split("-")[1]):
        raise argparse.ArgumentTypeError("expected a positive range START-END")
    return raw


def build_parser():
    p = argparse.ArgumentParser(description="Run pinned upstream cann-bench evaluation or preflight over SSH")
    p.add_argument("--lab", type=Path, help="Lab directory (defaults to workspace .c2kernel-lab / $C2KERNEL_LAB_DIR)")
    p.add_argument("--evidence-dir", type=Path, help="Local directory for sanitized reports and profiler CSVs")
    p.add_argument("--operator", help="Target operator name (required unless --check-only is set)")
    p.add_argument("--upstream-commit", type=_commit, default=DEFAULT_COMMIT)
    p.add_argument("--upstream-dir", default="~/cann-bench")
    p.add_argument("--remote-python", default="python3")
    p.add_argument("--cann-set-env", default="")
    p.add_argument("--repeat", type=_pos_int, default=5)
    p.add_argument("--case-id-range", type=_case_range)
    p.add_argument("--build-timeout", type=_pos_int, default=600)
    p.add_argument("--check-only", action="store_true", help="Verify remote pinned checkout and overlay runtime")
    p.add_argument("candidate_dir", nargs="?", type=Path)
    p.add_argument("result_json", nargs="?", type=Path)
    return p


def _write_redacted_evidence(evidence_dir, archive_raw, secret):
    dest, seen = evidence_dir.resolve(), set()
    with tarfile.open(fileobj=io.BytesIO(archive_raw), mode="r:gz") as tf:
        for item in tf:
            rel = remote_exec.relative(item.name)
            rel_str = str(rel)
            if not item.isreg() or rel_str in seen or rel.parts[0] not in ("reports", "build", "prof_data"):
                raise ValueError(f"invalid evidence artifact entry: {item.name!r}")
            seen.add(rel_str)
            text = tf.extractfile(item).read().decode("utf-8", errors="replace")
            if rel_str.endswith(".json") and secret:
                try:
                    parsed = json.loads(text)
                except ValueError:
                    text = probe.redact_text(text, secret)
                else:
                    clean = probe.redact_string_values(parsed, secret)
                    if clean != parsed:
                        text = json.dumps(clean, ensure_ascii=False, indent=2) + "\n"
            else:
                text = probe.redact_text(text, secret)
            target = dest / rel_str
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("x", encoding="utf-8") as handle:
                handle.write(text)


def _redact_reply_fields(reply, secret):
    if not secret:
        return reply
    clean = dict(reply)
    if isinstance(clean.get("error"), str):
        clean["error"] = probe.redact_text(clean["error"], secret)
    if "env_facts" in clean:
        clean["env_facts"] = probe.redact_string_values(clean["env_facts"], secret)
    return clean


def run_session(args):
    secret = None
    try:
        if args.lab is not None:
            lab_dir = hosts.resolve_lab_dir(args.lab)
        else:
            try:
                root = problem.find_problem()
            except ValueError:
                root = None
            lab_dir = problem.problem_lab(None, root)
        loaded = hosts.load_hosts(lab_dir)
        if len(loaded) != 1:
            raise ValueError(f"Expected 1 active host in {hosts.hosts_path(lab_dir)}; found {len(loaded)} (use {hosts.C2KERNEL_HOSTS_ENV})")
        _, record = next(iter(loaded.items()))
        secret = record.get("password")
        devices = record.get("devices")
        if not isinstance(devices, list) or len(devices) != 1:
            raise ValueError(f"Set an explicit single-device list in hosts.toml (or override via {hosts.C2KERNEL_HOSTS_ENV}); got {devices!r}")
        if secret:
            transport.check_local_openssh()
        archive_bytes = b"" if args.check_only else exec_runner.pack_candidate_dir(args.candidate_dir)[0]
        req = {"check_only": args.check_only, "operator": args.operator, "upstream_commit": args.upstream_commit,
               "upstream_dir": args.upstream_dir, "repeat": args.repeat, "case_id_range": args.case_id_range,
               "build_timeout": args.build_timeout, "device": devices[0], "archive_size": len(archive_bytes)}
        remote_cmd = " ".join(["bash", "-c", shlex.quote(_REMOTE_BOOT), "--",
                               shlex.quote(args.cann_set_env), shlex.quote(args.remote_python), shlex.quote(_REMOTE_SCRIPT)])
        ssh_cmd = transport.ssh_exec_command(record, remote_cmd, known_hosts=transport.ensure_known_hosts(lab_dir))
        proc = subprocess.run(ssh_cmd, input=json.dumps(req).encode("utf-8") + b"\n" + archive_bytes,
                              capture_output=True, env=transport.child_env(record))
        stdout_raw, stderr_raw, rc = proc.stdout, proc.stderr, proc.returncode
    except Exception as error:
        return {"status": "infra_error", "error": probe.redact_text(str(error), secret)}

    stderr_text = probe.redact_text(stderr_raw.decode("utf-8", errors="replace"), secret)
    if stderr_text:
        sys.stderr.write(stderr_text)
    if rc != 0:
        return {"status": "infra_error", "error": stderr_text.strip()[-400:] or f"SSH exited with status {rc}"}
    nl = stdout_raw.find(b"\n")
    if nl < 0:
        return {"status": "infra_error", "error": "truncated response from remote evaluator"}
    try:
        reply = json.loads(stdout_raw[:nl].decode("utf-8"))
    except ValueError:
        return {"status": "infra_error", "error": "invalid JSON header from remote evaluator"}
    tail = stdout_raw[nl + 1 :]
    if not isinstance(reply, dict) or reply.pop("archive_bytes", None) != len(tail):
        return {"status": "infra_error", "error": "incomplete artifact archive from remote evaluator"}
    if not args.check_only and args.evidence_dir is not None and tail:
        try:
            _write_redacted_evidence(args.evidence_dir, tail, secret)
        except Exception as error:
            return {"status": "infra_error", "error": probe.redact_text(str(error), secret)}
    allowed = ("ok", "infra_error") if args.check_only else ("passed", "eval_failed", "infra_error")
    if reply.get("status") not in allowed:
        return {"status": "infra_error", "error": "unexpected status from remote evaluator"}
    return _redact_reply_fields(reply, secret)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.check_only:
        if args.candidate_dir is not None or args.result_json is not None:
            parser.error("--check-only does not take candidate_dir or result_json")
        result = run_session(args)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result.get("status") == "ok" else 1
    if not args.operator or args.candidate_dir is None or args.result_json is None:
        parser.error("--operator, candidate_dir, and result_json are required unless --check-only is set")
    result = run_session(args)
    args.result_json.parent.mkdir(parents=True, exist_ok=True)
    args.result_json.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if result.get("status") == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
