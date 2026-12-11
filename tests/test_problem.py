import fcntl
import json
import os
from pathlib import Path
import sys
import time
import tomllib

import pytest

from c2kernel import cli, hosts, problem, setup


LOCAL = """\
import json
from pathlib import Path
import sys

candidate, result = map(Path, sys.argv[1:3])
source = candidate / "source.py"
data = json.loads(source.read_text())
source.write_text("modified by evaluator")
assert sys.argv[3] == "{literal}"
result.write_text(json.dumps(data))
print("local evidence")
"""


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.delenv(hosts.LAB_DIR_ENV, raising=False)
    lab = tmp_path / "host/.c2kernel"
    root = tmp_path / "demo-op"
    assert cli.main(["problem", "init", str(root), "--lab", str(lab)]) == 0
    script = root / "reference/eval_local.py"
    script.write_text(LOCAL)
    with (root / "problem.toml").open("a") as config:
        config.write('files = ["reference/eval_local.py"]\n')
        args = [sys.executable, "{definition_dir}/reference/eval_local.py", "{candidate_dir}", "{result_json}", "{literal}"]
        config.write("argv = " + json.dumps(args) + "\n")
    draft = root / "candidates/v1"
    draft.mkdir()
    (draft / "source.py").write_text(json.dumps({"status": "passed", "metrics": {"speedup": 1.25},
                                                "env_facts": {"runner": "local"}}))
    monkeypatch.chdir(draft)
    return root, lab, draft


def test_workspace_and_frozen_candidate(workspace, capsys):
    root, lab, draft = workspace
    config = tomllib.loads((root / "problem.toml").read_text())
    assert set(config) == {"problem_id", "evaluator", "primary_metric", "higher_is_better", "benchmark"}
    assert config["problem_id"] == "demo-op"
    assert not (root / "README.md").exists() and not (root / "wiki").exists()
    assert not any(str(lab) in (root / f).read_text() for f in ("AGENTS.md", "NOTES.md", "problem.toml"))
    src = draft / "source.py"
    src.chmod(0o755)
    original = src.read_bytes()
    (draft / "build").mkdir()
    (draft / "build/ignored").touch()
    capsys.readouterr()
    assert cli.main(["eval", str(draft), "--hypothesis", "baseline", "--json"]) == 0
    record = json.loads(capsys.readouterr().out)
    run = root / "runs" / record["run_id"]
    assert record["hypothesis"] == "baseline" and record["metrics"] == {"speedup": 1.25}
    assert record["metric_source"] == "evidence/result.json"
    assert (run / "evidence/logs/stdout.log").read_text().strip() == "local evidence"
    frozen = run / "candidate/source.py"
    assert frozen.read_bytes() == original == src.read_bytes()
    assert frozen.stat().st_mode & 0o777 == 0o555
    assert not (run / "candidate/build").exists()
    for path in (src, run / "candidate"):
        other = problem.evaluate(root, lab, path)
        assert other["candidate_sha256"] == record["candidate_sha256"] and other["run_id"] != record["run_id"]
    assert not list((lab / "state/active-runs").iterdir())
    (root / ".c2kernel-lab").unlink()
    assert cli.main(["show", record["run_id"], "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == record
    assert cli.main(["status"]) == 0
    assert not (root / ".c2kernel-lab").exists()


def test_lab_binding_and_explicit_wiki(workspace, tmp_path, monkeypatch):
    root, lab, draft = workspace
    binding = root / ".c2kernel-lab"
    original = binding.read_bytes()
    other = tmp_path / "other/.c2kernel"
    monkeypatch.setenv(hosts.LAB_DIR_ENV, str(other))
    assert cli.main(["problem", "init", str(tmp_path / "new"), "--lab", str(lab)]) == 1
    assert cli.main(["eval", str(draft)]) == cli.main(["problem", "sync-wiki"]) == 1
    assert cli.main(["eval", str(draft), "--lab", str(other)]) == 0
    assert binding.read_bytes() == original
    wiki = tmp_path / "source-wiki"
    wiki.mkdir()
    (wiki / "guide.md").write_text("first")
    binding.unlink()
    monkeypatch.delenv(hosts.LAB_DIR_ENV)
    assert cli.main(["eval", str(draft)]) == cli.main(["problem", "sync-wiki"]) == 1
    assert cli.main(["problem", "sync-wiki", "--wiki-src", str(wiki)]) == 0
    assert (root / "wiki/guide.md").stat().st_mode & 0o222 == 0
    (wiki / "guide.md").unlink()
    (wiki / "another.md").write_text("second")
    assert cli.main(["problem", "sync-wiki", "--wiki-src", str(wiki)]) == 0
    assert [p.name for p in (root / "wiki").iterdir()] == ["another.md"]
    assert not binding.exists() and not (root / ".c2kernel").exists()


def test_workspace_and_source_overlap(workspace):
    root, lab, draft = workspace
    for path in (lab.parent / "nested", root / "nested", root.parent):
        with pytest.raises(ValueError):
            problem.init_problem(path, lab)
    for path in (root, root.parent, root / "runs", lab, lab / "state/active-runs"):
        with pytest.raises(ValueError):
            problem.evaluate(root, lab, path)


@pytest.mark.parametrize("kind", ["credential", "symlink", "hardlink"])
def test_no_unsafe_candidate_is_published(workspace, kind):
    root, lab, draft = workspace
    if kind == "credential":
        (draft / ".claude").mkdir()
        (draft / ".claude/settings.json").write_text("{}")
    elif kind == "symlink":
        (draft / "linked").symlink_to(draft / "source.py")
    else:
        os.link(draft / "source.py", draft / "linked")
    with pytest.raises(ValueError):
        problem.evaluate(root, lab, draft)
    assert not list((root / "runs").iterdir())


def test_freeze_definition_before_executing(workspace, monkeypatch):
    root, lab, draft = workspace
    original = problem._command
    def change_after_freezing(ctx):
        assert ctx.definition_dir.joinpath("reference/eval_local.py").read_text() == LOCAL
        (root / "reference/eval_local.py").write_text("raise RuntimeError('changed')")
        return original(ctx)
    before = problem.status(root)["definition_sha256"]
    monkeypatch.setattr(problem, "_command", change_after_freezing)
    record = problem.evaluate(root, lab, draft)
    assert record["status"] == "passed" and record["definition_sha256"] == before
    assert problem.status(root)["runs"] == []
    assert problem.status(root, all_definitions=True)["history"] == [record]


def test_rankings_use_definition_environment_and_finite_metric(workspace):
    root, lab, draft = workspace
    first = problem.evaluate(root, lab, draft)
    config = root / "problem.toml"
    with config.open("a") as f:
        f.write("\n[limits]\ntimeout = 12\n")
    results = []
    for value, facts in [(2.5, {"runner":"local"}), (3, {"runner":"other"}), (4, {}), (None, {"runner":"local"})]:
        (draft / "source.py").write_text(json.dumps(dict(status="passed", metrics={"speedup":value}, env_facts=facts)))
        results.append(problem.evaluate(root, lab, draft))
    best, other, no_env, no_metric = results
    rankings = problem.status(root)["rankings"]
    assert best["definition_sha256"] == first["definition_sha256"]
    assert rankings[best["env_sha256"]]["run_ids"] == [best["run_id"], first["run_id"]]
    assert rankings[other["env_sha256"]]["best_run_id"] == other["run_id"]
    assert len(problem.status(root)["runs"]) == 5 and len(rankings) == 2
    assert no_env["env_sha256"] is None and no_metric["status"] == "passed"
    assert "primary_value" not in best
    config.write_text(config.read_text().replace("higher_is_better = true", "higher_is_better = false"))
    assert problem.status(root)["rankings"] == {} and len(problem.status(root, all_definitions=True)["history"]) == 5
    for value in (3, 1, 2):
        (draft / "source.py").write_text(json.dumps(dict(status="passed", metrics={"speedup": value},
                                                        env_facts={"runner": "local"})))
        run = problem.evaluate(root, lab, draft)
        if value == 1:
            lowest = run["run_id"]
    assert problem.status(root)["rankings"][run["env_sha256"]]["best_run_id"] == lowest


def test_command_exit_status_and_definition_attribution(workspace):
    root, lab, draft = workspace
    (draft / "source.py").write_text(json.dumps({"status": "passed", "definition_sha256": "unrelated"}))
    script = root / "reference/eval_local.py"
    script.write_text(LOCAL + "\nsys.exit(1)\n")
    run = problem.evaluate(root, lab, draft)
    assert run["status"] == "eval_failed" and run["definition_sha256"] == problem.status(root)["definition_sha256"]
    script.write_text("import sys\nsys.exit(2)\n")
    assert problem.evaluate(root, lab, draft)["status"] == "eval_failed"


def test_cleanup_and_status_are_scoped_to_owner_and_lock(workspace, tmp_path):
    root, lab, draft = workspace
    def pending(at_lab, owner):
        run_id = setup.generate_request_id()
        stage = at_lab / "state/active-runs" / run_id
        stage.mkdir(parents=True)
        (stage / "run.lock").write_bytes(os.fsencode(owner))
        partial = root / "runs" / (".publish-" + run_id)
        partial.mkdir()
        (partial / "record.json").write_text("incomplete")
        return stage, partial
    stale, stale_copy = pending(lab, root)
    live, live_copy = pending(lab, root)
    foreign, foreign_copy = pending(tmp_path / "other-lab", root)
    unrelated, _ = pending(lab, tmp_path / "other-problem")
    with (live / "run.lock").open("rb") as lock, (foreign / "run.lock").open("rb") as foreign_lock:
        for active in (lock, foreign_lock):
            fcntl.flock(active, fcntl.LOCK_EX)
        assert problem.status(root, lab)["active_runs"] == [live.name]
        assert problem.status(root, lab)["runs"] == []
        with pytest.raises(ValueError):
            problem.show(root, foreign_copy.name)
        assert problem.evaluate(root, lab, draft)["status"] == "passed"
        assert not stale.exists() and not stale_copy.exists()
        assert all(p.exists() for p in (live, live_copy, foreign, foreign_copy, unrelated))


def test_show_distinguishes_active_published_and_unknown_runs(workspace, tmp_path, monkeypatch, capsys):
    root, lab, draft = workspace
    record = problem.evaluate(root, lab, draft)
    def pending(at_lab, owner):
        run_id = setup.generate_request_id()
        stage = at_lab / "state/active-runs" / run_id
        stage.mkdir(parents=True)
        (stage / "run.lock").write_bytes(os.fsencode(owner))
        return stage
    stale = pending(lab, root)
    live = pending(lab, root)
    unrelated = pending(lab, tmp_path / "other-problem")
    missing = setup.generate_request_id()
    symlink_lab = tmp_path / "symlink-lab"
    symlink_lab.symlink_to(lab)
    with (live / "run.lock").open("rb") as lock, (unrelated / "run.lock").open("rb") as other_lock:
        for active in (lock, other_lock):
            fcntl.flock(active, fcntl.LOCK_EX)
        with pytest.raises(ValueError, match="still active"):
            problem.show(root, live.name, lab)
        capsys.readouterr()
        assert cli.main(["show", live.name]) == 1
        assert "still active" in capsys.readouterr().err
        for rid in (stale.name, unrelated.name, missing):
            with pytest.raises(ValueError, match=f"Unknown run ID: {rid}"):
                problem.show(root, rid, lab)
        assert stale.exists() and live.exists()

        monkeypatch.setenv(hosts.LAB_DIR_ENV, str(tmp_path / "conflict-lab"))
        assert cli.main(["show", record["run_id"], "--json"]) == 0
        assert json.loads(capsys.readouterr().out) == record
        assert cli.main(["show", record["run_id"], "--lab", str(symlink_lab), "--json"]) == 0
        assert json.loads(capsys.readouterr().out) == record
        assert cli.main(["show", missing, "--lab", str(symlink_lab)]) == 1
        assert "symlink" in capsys.readouterr().err
        assert cli.main(["show", live.name, "--lab", str(lab)]) == 1
        assert "still active" in capsys.readouterr().err
        assert cli.main(["show", live.name]) == 1
        assert f"Unknown run ID: {live.name}" in capsys.readouterr().err

    monkeypatch.delenv(hosts.LAB_DIR_ENV)
    (root / ".c2kernel-lab").unlink()
    assert cli.main(["show", missing]) == 1
    assert f"Unknown run ID: {missing}" in capsys.readouterr().err

    for still_locked in (False, True):
        mid_id = setup.generate_request_id()
        mid_record = dict(record, run_id=mid_id)
        def publish_mid_query(r, l, rid=mid_id, rec=mid_record, locked=still_locked):
            dest = r / "runs" / rid
            dest.mkdir(parents=True)
            (dest / "record.json").write_text(json.dumps(rec))
            return [rid] if locked else []
        monkeypatch.setattr(problem, "_active_runs", publish_mid_query)
        assert problem.show(root, mid_id, lab) == mid_record

    late_id = setup.generate_request_id()
    late_record = dict(record, run_id=late_id)
    def publish_during_lab_resolve():
        dest = root / "runs" / late_id
        dest.mkdir(parents=True)
        (dest / "record.json").write_text(json.dumps(late_record))
        return None
    assert problem.show(root, late_id, publish_during_lab_resolve) == late_record


@pytest.mark.parametrize("timeout", [False, True])
def test_local_process_group_cleanup(workspace, tmp_path, timeout):
    root, lab, draft = workspace
    marker = tmp_path / "worker-finished"
    worker = f"import time,pathlib;time.sleep(0.8);pathlib.Path({str(marker)!r}).touch()"
    script = ("import subprocess,sys,time\n"
              f"subprocess.Popen([sys.executable,'-c',{worker!r}], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n")
    (root / "reference/eval_local.py").write_text(script + ("time.sleep(30)\n" if timeout else LOCAL))
    with (root / "problem.toml").open("a") as f:
        f.write("\n[limits]\ntimeout = 0.4\n")
    result = problem.evaluate(root, lab, draft)
    assert result["status"] == ("infra_error" if timeout else "passed")
    time.sleep(0.9)
    assert not marker.exists()


def test_command_evaluator_expands_lab_dir_without_changing_definition_sha256(workspace, tmp_path):
    root, lab, draft = workspace
    (root / "reference/eval_local.py").write_text(
        "import json, pathlib, sys\n"
        "seen_lab, result_arg = sys.argv[1], sys.argv[2]\n"
        "pathlib.Path(result_arg).write_text(json.dumps({"
        "'status': 'passed', 'metrics': {'speedup': 1.5}, 'env_facts': {'seen_lab': seen_lab}}))\n"
    )
    argv = [sys.executable, "{definition_dir}/reference/eval_local.py", "{lab_dir}", "{result_json}"]
    (root / "problem.toml").write_text(
        'problem_id = "demo-op"\n'
        'evaluator = "command"\n'
        'primary_metric = "speedup"\n'
        'higher_is_better = true\n\n'
        "[benchmark]\n"
        'files = ["reference/eval_local.py"]\n'
        "argv = " + json.dumps(argv) + "\n"
    )
    first = problem.evaluate(root, lab, draft)
    assert first["status"] == "passed"
    first_raw = json.loads((root / "runs" / first["run_id"] / "evidence/result.json").read_text())
    assert first_raw["env_facts"]["seen_lab"] == str(lab)

    second_lab = tmp_path / "second-host/.c2kernel"
    second_lab.mkdir(parents=True)
    second = problem.evaluate(root, second_lab, draft)
    assert second["status"] == "passed"
    second_raw = json.loads((root / "runs" / second["run_id"] / "evidence/result.json").read_text())
    assert second_raw["env_facts"]["seen_lab"] == str(second_lab)
    assert first["definition_sha256"] == second["definition_sha256"]
    assert first["env_sha256"] != second["env_sha256"]
