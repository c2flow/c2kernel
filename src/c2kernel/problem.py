"""Portable problem workspaces, candidate snapshots, and the local evaluation ledger."""

import contextlib
from dataclasses import dataclass
import fcntl
import hashlib
from importlib import metadata
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import tomllib

from c2kernel import hosts, setup
from c2kernel.exec_runner import _candidate_entry
from c2kernel.remote_exec import regular_tree, reject_credential, relative


def find_problem(start=None):
    start = Path(start or ".").resolve()
    for path in (start, *start.parents):
        if (path / "problem.toml").is_file():
            return path
    raise ValueError(f"No problem.toml found above {start}")


def problem_lab(explicit=None, root=None, *, optional=False):
    configured = os.environ.get(hosts.LAB_DIR_ENV)
    if explicit is not None:
        lab = hosts.resolve_lab_dir(explicit)
        if root is None and configured and hosts.resolve_lab_dir(configured) != lab:
            raise ValueError("Conflicting Lab paths at initialization")
        return lab
    paths = set()
    if configured:
        paths.add(hosts.resolve_lab_dir(configured))
    if root is not None and (root / ".c2kernel-lab").is_file():
        paths.add(hosts.resolve_lab_dir((root / ".c2kernel-lab").read_text().strip()))
    if len(paths) == 1:
        return paths.pop()
    if optional:
        return None
    raise ValueError("A unique Lab is required. Supply --lab to select one")


def overlaps(left, right):
    return left.is_relative_to(right) or right.is_relative_to(left)


def copy_tree(source, dest, select=None, *, writable=False):
    """Copy verified files, preserving executable bits."""
    dest.mkdir(parents=True, exist_ok=True)
    for name, info, stream in regular_tree(source, select):
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            shutil.copyfileobj(stream, output)
        path.chmod((0o555 if info.st_mode & 0o111 else 0o444) | (0o200 if writable else 0))


def sync_wiki(root, source):
    source = Path(source).resolve(strict=True)
    dest = root / "wiki"
    if overlaps(source, dest):
        raise ValueError("Wiki source and projection overlap")
    with tempfile.TemporaryDirectory(dir=root) as temp:
        tree = Path(temp) / "wiki"
        copy_tree(source, tree, _candidate_entry)
        if dest.exists():
            shutil.rmtree(dest)
        tree.rename(dest)
    return dest


def init_problem(directory, lab, *, problem_id=None, evaluator="command", primary_metric="speedup",
                 higher_is_better=True, benchmark=None, wiki_src=None, reference=None):
    root = Path(directory).resolve()
    checkout = next((p for p in Path(__file__).resolve().parents if (p / ".git").exists()), None)
    lab_root = lab.parent if lab.name == ".c2kernel" else lab
    for forbidden in (lab_root, checkout):
        if forbidden and overlaps(root, forbidden):
            raise ValueError(f"Create the problem outside {forbidden}")
    if any((p / "problem.toml").exists() for p in root.parents) or (root.exists() and any(root.iterdir())):
        raise ValueError("Expected a new or empty, independent problem directory")
    root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root.parent) as temp:
        tree = Path(temp) / "problem"
        for sub in ("reference", "runs", "candidates"):
            (tree / sub).mkdir(parents=True, exist_ok=True)
        fields = dict(problem_id=problem_id or root.name, evaluator=evaluator, primary_metric=primary_metric,
                      higher_is_better=higher_is_better)
        def table(values):
            return "".join(f"{k} = {json.dumps(v, ensure_ascii=False)}\n" for k, v in values.items())
        (tree / "problem.toml").write_text(table(fields) + "\n[benchmark]\n" + table(benchmark or {}))
        (tree / ".c2kernel-lab").write_text(str(lab) + "\n")
        (tree / ".gitignore").write_text("/.c2kernel-lab\n/wiki/\n/candidates/\n/runs/.publish-*/\n")
        (tree / "AGENTS.md").write_text(
            "# Problem research\n\nRead problem.toml, reference/, and the optional wiki/. "
            "Check c2kernel status before starting an experiment. Edit candidates/ and use "
            "c2kernel eval <candidate> to freeze and evaluate it. Inspect c2kernel show <run_id> "
            "and its evidence, then record conclusions and next steps in NOTES.md. "
            "Treat runs/ as immutable. Get approval before changing the benchmark definition.\n")
        (tree / "NOTES.md").write_text("# Research notes\n")
        if reference is not None:
            copy_tree(reference, tree / "reference")
        source = Path(wiki_src) if wiki_src is not None else lab.parent / "wiki"
        if wiki_src is not None or source.is_dir():
            if overlaps(source.resolve(), root):
                raise ValueError("Wiki source overlaps the problem directory")
            sync_wiki(tree, source)
        tree.rename(root)
    return root


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def compute_definition_sha256(evaluator, primary_metric, higher_is_better, benchmark_table, files_digests):
    return _digest([evaluator, primary_metric, higher_is_better, benchmark_table, files_digests])


def _single_file(path, dest=None):
    """Hash the same regular-file bytes and executable bit used for the copy."""
    reject_credential(path)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"Expected a single-link regular file: {path.name}")
        executable = bool(info.st_mode & 0o111)
        data = stream.read()
    if dest is not None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        dest.chmod(0o555 if executable else 0o444)
    return [executable, hashlib.sha256(data).hexdigest()]


def _definition(root, config, dest=None):
    benchmark = config.get("benchmark", {})
    files = {}
    if config["evaluator"] == "command":
        for name in benchmark.get("files", []):
            path = root / relative(name)
            if path.resolve() != path:
                raise ValueError(f"Expected a plain definition file: {name}")
            files[name] = _single_file(path, dest / name if dest else None)
    return compute_definition_sha256(config["evaluator"], config["primary_metric"],
                                     config.get("higher_is_better", True), benchmark, files)


def _candidate(source, dest):
    dest.mkdir()
    if source.is_dir():
        copy_tree(source, dest, _candidate_entry)
    else:
        if not _candidate_entry(source, False):
            raise ValueError("Candidate is excluded from the source snapshot")
        _single_file(source, dest / source.name)
    files = {name: [bool(info.st_mode & 0o111), hashlib.file_digest(stream, "sha256").hexdigest()]
             for name, info, stream in regular_tree(dest)}
    if not files:
        raise ValueError("Candidate contains no source files")
    return _digest(files)


@dataclass(frozen=True)
class Evaluation:
    lab_dir: Path
    candidate_dir: Path
    definition_dir: Path
    evidence_dir: Path
    benchmark: dict
    limits: dict
    primary_metric: str
    higher_is_better: bool


def _command(ctx):
    result_path = ctx.evidence_dir / "result.json"
    paths = {"{lab_dir}": ctx.lab_dir, "{candidate_dir}": ctx.candidate_dir, "{definition_dir}": ctx.definition_dir,
             "{evidence_dir}": ctx.evidence_dir, "{result_json}": result_path}
    args = ctx.benchmark.get("argv")
    if not isinstance(args, list) or not args or not all(isinstance(arg, str) for arg in args):
        raise ValueError("Set [benchmark].argv to a non-empty argument list")
    pattern = re.compile("|".join(map(re.escape, paths)))
    argv = [pattern.sub(lambda m: str(paths[m[0]]), arg) for arg in args]
    logs = ctx.evidence_dir / "logs"
    logs.mkdir()
    with (logs / "stdout.log").open("wb") as stdout, (logs / "stderr.log").open("wb") as stderr:
        proc = subprocess.Popen(argv, cwd=ctx.candidate_dir, start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
        try:
            rc = proc.wait(timeout=ctx.limits.get("timeout"))
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    if not result_path.exists() and rc:
        return {"status": "eval_failed"}
    raw = json.loads(result_path.read_text())
    if not isinstance(raw, dict):
        raise ValueError("Expected a result object")
    result = {key: raw[key] for key in ("status", "metrics", "env_facts", "error") if key in raw}
    if rc and result.get("status", "passed") == "passed":
        result["status"] = "eval_failed"
    result["metric_source"] = "evidence/result.json"
    return result


def _evaluator(name):
    if name == "command":
        return _command
    plugins = metadata.entry_points(group="c2kernel.evaluators", name=name)
    if len(plugins) != 1:
        raise ValueError(f"Expected one installed evaluator named {name!r}")
    return next(iter(plugins)).load().evaluate


def _active_runs(root, lab, *, cleanup=False):
    live = []
    for stage in (lab / "state/active-runs").glob("*"):
        if not setup._GENERATED_REQUEST_ID_RE.fullmatch(stage.name):
            continue
        try:
            lock = (stage / "run.lock").open("rb")
        except FileNotFoundError:
            continue
        with lock:
            if lock.read() != os.fsencode(root):
                continue
            try:
                fcntl.flock(lock, (fcntl.LOCK_EX if cleanup else fcntl.LOCK_SH) | fcntl.LOCK_NB)
            except BlockingIOError:
                live.append(stage.name)
                continue
            if cleanup:
                partial = root / "runs" / (".publish-" + stage.name)
                if partial.exists():
                    shutil.rmtree(partial)
                if stage.exists():
                    shutil.rmtree(stage)
    return sorted(live)


def evaluate(root, lab, candidate, hypothesis=None):
    source = Path(candidate).absolute()
    if source.is_symlink() or root.is_relative_to(source.resolve()) or (root / "runs").is_relative_to(source.resolve()):
        raise ValueError("Candidate must be a source file or directory outside ledger roots")
    if overlaps(source.resolve(), lab):
        raise ValueError("Candidate overlaps the Lab")
    config = tomllib.loads((root / "problem.toml").read_text())
    _active_runs(root, lab, cleanup=True)
    run_id = setup.generate_request_id()
    lab.mkdir(parents=True, mode=0o700, exist_ok=True)
    state = lab / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    stage = state / "active-runs" / run_id
    stage.parent.mkdir(mode=0o700, exist_ok=True)
    stage.mkdir(mode=0o700)
    runs = root / "runs"
    runs.mkdir(exist_ok=True)
    with (stage / "run.lock").open("xb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock.write(os.fsencode(root))
        lock.flush()
        partial = runs / (".publish-" + run_id)
        try:
            frozen = stage / "candidate"
            candidate_hash = _candidate(source, frozen)
            work = stage / "work"
            definition = work / "definition"
            definition.mkdir(parents=True)
            definition_hash = _definition(root, config, definition)
            evidence = stage / "evidence"
            evidence.mkdir()
            ctx = Evaluation(lab, work / "candidate", definition, evidence, config.get("benchmark", {}),
                             config.get("limits", {}), config["primary_metric"], config.get("higher_is_better", True))
            copy_tree(frozen, ctx.candidate_dir, writable=True)
            try:
                result = _evaluator(config["evaluator"])(ctx)
                if not isinstance(result, dict) or result.get("status") not in (
                        "passed", "eval_failed", "busy", "contaminated", "infra_error"):
                    raise ValueError("Evaluator returned an invalid status")
                if not isinstance(result.get("metrics", {}), dict) or not isinstance(result.get("env_facts", {}), dict):
                    raise ValueError("Invalid evaluator metrics or environment facts")
            except (Exception, KeyboardInterrupt) as error:
                result = dict(status="infra_error", error=str(error) or "Evaluation interrupted")
            record = dict(run_id=run_id, status=result["status"], candidate_sha256=candidate_hash,
                          definition_sha256=result.get("definition_sha256", definition_hash),
                          env_sha256=_digest(result["env_facts"]) if result.get("env_facts") else None,
                          metrics=result.get("metrics", {}))
            for key in ("metric_source", "error"):
                if result.get(key):
                    record[key] = result[key]
            if hypothesis is not None:
                record["hypothesis"] = hypothesis
            partial.mkdir()
            shutil.copytree(frozen, partial / "candidate")
            copy_tree(evidence, partial / "evidence")
            (partial / "record.json").write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n")
            (partial / "record.json").chmod(0o444)
            partial.rename(runs / run_id)
            return record
        finally:
            if partial.exists():
                shutil.rmtree(partial)
            shutil.rmtree(stage)


def show(root, run_id, lab=None):
    if not setup._GENERATED_REQUEST_ID_RE.fullmatch(run_id):
        raise ValueError("Invalid run ID")
    path = root / "runs" / run_id / "record.json"
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        resolved = lab() if callable(lab) else lab
        active = resolved is not None and resolved.is_dir() and run_id in _active_runs(root, resolved)
        try:
            return json.loads(path.read_text())
        except FileNotFoundError:
            pass
        if active:
            raise ValueError(f"Run {run_id} is still active; wait for completion before calling show") from None
        raise ValueError(f"Unknown run ID: {run_id}") from None


def status(root, lab=None, *, all_definitions=False):
    config = tomllib.loads((root / "problem.toml").read_text())
    current = _definition(root, config)
    records, history, rankings = [], [], {}
    for path in sorted((root / "runs").glob("*")):
        if not setup._GENERATED_REQUEST_ID_RE.fullmatch(path.name) or not path.is_dir():
            continue
        record = show(root, path.name)
        if record["definition_sha256"] != current:
            if all_definitions:
                history.append(record)
            continue
        records.append(record)
        value = record["metrics"].get(config["primary_metric"])
        env = record["env_sha256"]
        if record["status"] == "passed" and env and type(value) in (int, float) and math.isfinite(value):
            rankings.setdefault(env, []).append((value, path.name))
    for env, entries in rankings.items():
        entries.sort(key=lambda item: item[0], reverse=config.get("higher_is_better", True))
        rankings[env] = {"best_run_id": entries[0][1], "run_ids": [rid for _, rid in entries]}
    result = dict(definition_sha256=current, runs=records, rankings=rankings)
    if all_definitions:
        result["history"] = history
    if lab and lab.is_dir():
        result["active_runs"] = _active_runs(root, lab)
    return result
