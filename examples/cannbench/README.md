# CANNBench Autonomous Research Example (SSH + External Leaderboard)

Configure a standalone problem workspace on any Unix control machine (macOS or Linux) evaluated over SSH against a remote Ascend host and pinned [`hicann/cann-bench`](https://github.com/hicann/cann-bench) (`2111d82d9251d36d0600a2426297a82ade5ef4c6`). The walkthrough below uses `SwiGlu`; switching to any other single-device operator supported on your target hardware only changes the copied task folder and `--operator` in `problem.toml`.

## Prerequisites

1. **Control machine**: Python 3.12 with `c2kernel` active on `PATH` (`source .venv/bin/activate`), `zip`, and OpenSSH (`ssh` / `scp`).
2. **Remote Ascend host (one-time setup)**: CANN toolkit + Python with `torch`, `torch_npu`, `triton` (or `triton-ascend`), `pip`, `setuptools`, `wheel`, `pyyaml`, and `numpy`. Clone the pinned benchmark outside any `c2kernel` `work_root` and prebuild its helper wheel once (your base Python environment is not modified):

```bash
git clone https://github.com/hicann/cann-bench.git ~/cann-bench
git -C ~/cann-bench checkout 2111d82d9251d36d0600a2426297a82ade5ef4c6
PYTHON=python3 bash ~/cann-bench/src/cann_bench_utils/build.sh
```

> **Direct SSH device note**: This minimal script runs serially without cross-session device locks or container card remapping. Use an idle NPU card, set `devices` explicitly in `hosts.toml` to the visible NPU index inside your SSH session, and confirm any old remote run has exited before retrying after an SSH drop or local timeout.

## 1. Configure Your Lab Inventory

Create `~/kernel-lab/.c2kernel/hosts.toml` (`chmod 600`), or append a host section to your existing `hosts.toml`:

```toml
[hosts.ascend-dev]
address = "ascend-host"
devices = [0]
```

Verify connectivity with `c2kernel host probe ascend-dev --lab ~/kernel-lab/.c2kernel`.

## 2. Initialize the Problem Workspace (`SwiGlu`)

Create the workspace outside both the `c2kernel` checkout and `~/kernel-lab`, copy the evaluator template and the operator's task files (`proto.yaml`, `desc.md`, `cases.yaml`, `cases.csv`, `golden.py` — via `scp` from the remote host or `cp` from a local `hicann/cann-bench` checkout at the same commit), and run the read-only remote preflight:

```bash
EXAMPLE_DIR="/path/to/examples/cannbench"
c2kernel problem init ~/problems/swiglu --lab ~/kernel-lab/.c2kernel
cp "$EXAMPLE_DIR/problem.toml" ~/problems/swiglu/problem.toml
cp "$EXAMPLE_DIR/reference/contract.md" "$EXAMPLE_DIR/reference/eval_remote.py" ~/problems/swiglu/reference/
scp "ascend-host:~/cann-bench/tasks/level1/swi_glu/*" ~/problems/swiglu/reference/
cd ~/problems/swiglu

python3 reference/eval_remote.py --check-only
```

- **Non-default remote paths**: Pass `--upstream-dir`, `--remote-python`, or `--cann-set-env` to `--check-only` and add the same flags to `[benchmark].argv` in `problem.toml` so future `c2kernel eval` runs stay self-contained.
- **Switching operators**: For another supported operator (e.g. `RmsNorm`), copy `tasks/<level>/<op>/*` into the new workspace's `reference/` and change `"SwiGlu"` (and `problem_id`) in `problem.toml`; `eval_remote.py` and `contract.md` need no edits.

## 3. Launch Your Coding Agent

Open your coding agent (Claude Code, Codex, OMP, etc.) in `~/problems/swiglu` (`candidates/` starts empty):

> Read `AGENTS.md`, `problem.toml`, and `reference/`. Implement a custom NPU kernel package under `candidates/`, evaluate it with `c2kernel eval`, inspect `c2kernel status` / `c2kernel show` and `runs/<run_id>/evidence/`, and iterate hypotheses to maximize `overall_score`, recording conclusions in `NOTES.md`.

Full 20-case `--repeat 5` runs use the pinned upstream default scoring configuration and take ~10 minutes per round on 910B2 (for a 1-minute smoke test first, add `"--case-id-range", "1-3"` to `[benchmark].argv`, then remove it before full optimization).

## 4. Zip Winning Snapshot for `cannbench.com`

```bash
c2kernel status
rm -f ~/problems/swiglu-submission.zip && (cd runs/<best_run_id>/candidate && zip -r ~/problems/swiglu-submission.zip .)
```

Upload `~/problems/swiglu-submission.zip` at `https://cannbench.com/submit` (the online platform remains the final authority for official scores).
