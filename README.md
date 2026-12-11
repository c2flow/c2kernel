# c2kernel

Autonomous kernel research engine and CLI.

`c2kernel` provides standalone problem workspaces, an offline evaluation ledger, and a built-in local `command` evaluator. Remote runtime setup (`c2kernel host setup`) uses user-supplied `c2kernel.hosts` plugins; no built-in host profiles are shipped.

## Installation

Requires a Unix-like OS (Linux/macOS) and Python 3.12 (`>=3.12,<3.13`):

```bash
uv sync
source .venv/bin/activate
c2kernel --help
```

Or install into another project (`uv add <path-or-git-url>`) or as a user tool (`uv tool install <path-or-git-url>`).

## Quick Start: Local Evaluation and Offline Ledger

A **lab directory** (e.g. `~/kernel-lab/.c2kernel`) stores local state and optional host config. Create each problem workspace outside it:

```bash
# 1. Initialize a standalone problem workspace (--problem-id defaults to the directory name)
c2kernel problem init ~/problems/demo --lab ~/kernel-lab/.c2kernel
cd ~/problems/demo
```

2. Add your evaluator script (e.g. `reference/eval_local.py`), put candidate source files under `candidates/v1/`, and edit `[benchmark]` in `problem.toml` (list the evaluator script and any local files it reads in `files`):

```toml
[benchmark]
files = ["reference/eval_local.py"]
argv = ["python3", "{definition_dir}/reference/eval_local.py", "{candidate_dir}", "{result_json}"]
```

`[benchmark].argv` expands `{candidate_dir}`, `{definition_dir}`, `{evidence_dir}`, `{result_json}`, and `{lab_dir}`.

Have the evaluator write JSON to `{result_json}` (`c2kernel eval` exits `0` only when `status == "passed"`):

```json
{"status": "passed", "metrics": {"speedup": 1.25}, "env_facts": {"device": "example-gpu", "runtime": "1.0"}}
```

3. Evaluate candidates and inspect results offline:

```bash
c2kernel eval candidates/v1 --hypothesis "vectorized load/store"
c2kernel status
c2kernel show <run_id>
```

- **Rankings**: `c2kernel status` matches runs against the current benchmark definition (`definition_sha256`) and ranks `passed` runs separately per `env_facts` (`env_sha256`).
- **Lab binding & offline reads**: `c2kernel problem init` saves the lab path in `.c2kernel-lab` for later `eval` calls (override with `--lab`); `status` and `show` work offline without a lab.
- **Optional docs sync**: `c2kernel problem sync-wiki` replaces the workspace's `wiki/` with a read-only copy of a shared `wiki/` directory (see `--help`).
- **End-to-end example**: [`examples/cannbench/`](examples/cannbench/) — standalone remote SSH workspace and external leaderboard walkthrough.

## Optional: Remote Host Inventory, Probing, and Setup

The built-in `command` evaluator runs on the machine invoking `c2kernel eval`; if you run directly on your target compute box, you can skip this section.

The commands below manage remote hosts from a control machine using `$C2KERNEL_LAB_DIR` or `./.c2kernel/` (`host` commands do not read `.c2kernel-lab`). `host list` and `host probe` work out of the box; for `host setup`, provide a `c2kernel.hosts` entry-point package returning a `c2kernel.profiles.HostProfile` (see `src/c2kernel/profiles.py`).

1. Point to your lab directory (make sure `.gitignore` ignores it) and create an owner-only `hosts.toml`:

```bash
export C2KERNEL_LAB_DIR=~/kernel-lab/.c2kernel
mkdir -p -m 700 "$C2KERNEL_LAB_DIR" && touch "$C2KERNEL_LAB_DIR/hosts.toml" && chmod 600 "$C2KERNEL_LAB_DIR/hosts.toml"
```

2. Add host entries (SSH key / `~/.ssh/config` auth by default; optional `port`, `user`, `password`; `host setup` requires `work_root` and `profile` or `--profile`):

```toml
[hosts.example-box]
address = "gpu-box"
devices = [0]
profile = "example_profile"
work_root = "/data/c2kernel"
```

3. List hosts, probe connectivity, inspect installed profiles, and set up or check a remote stack:

```bash
c2kernel host list
c2kernel host probe example-box
c2kernel host profiles
c2kernel host setup example-box
c2kernel host setup example-box --check-only
```

- **SSH and inventory**: `hosts.toml` must be an owner-only regular file (`0600`). Direct SSH connections only (no `ProxyJump`); host keys are stored in `<lab-dir>/state/known_hosts` without modifying `$HOME/.ssh/known_hosts`. `host probe` and `host setup --check-only` make zero remote writes.
- **`C2KERNEL_HOSTS`**: Optional JSON object to filter active hosts and override `devices` — e.g. `C2KERNEL_HOSTS='{"example-box": {"devices": [1]}}'` or `'{"example-box": {}}'`. Unset enables all hosts in `hosts.toml`.
- **`C2KERNEL_ARTIFACT_MIRRORS`**: Optional JSON object mapping an artifact's `sha256`, `filename`, or pinned `url` to an override download URL on cache miss (unmatched artifacts use pinned URLs; downloads remain SHA-256 and size verified).
