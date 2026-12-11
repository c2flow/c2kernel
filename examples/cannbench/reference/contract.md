# CANNBench Candidate & Evaluation Contract

Read the operator files in `reference/` (`proto.yaml`, `desc.md`, `cases.yaml`, `cases.csv`, and `golden.py`) alongside this contract before editing `candidates/<name>/`.

## 1. Build, Wheel, and Submission Hygiene

- **Offline wheel build**: Provide an executable `build.sh` (LF line endings) at the candidate root. Build offline with the active CANN toolchain (`$ASCEND_HOME_PATH`, `PATH`, `python3`, `cmake`, `ninja`, `bisheng`) without re-sourcing another `set_env.sh`, and leave `dist/cann_bench*.whl` in `dist/` (e.g. `python3 setup.py bdist_wheel` with `name="cann_bench"` in `setup.py`).
- **Operator export**: The evaluator runs `bash build.sh`, installs `dist/cann_bench*.whl`, and imports `cann_bench`. Provide a single root `cann_bench/__init__.py` that statically exports the function and signature declared under `schema` in `reference/proto.yaml`.
- **Clean text sources**: Keep candidate files pure UTF-8 text without control characters, symlinks, or binary/non-whitelisted files (`.so`, `.whl`, `.toml`, `.cfg`; put build config in `setup.py` / `CMakeLists.txt`) so `runs/<run_id>/candidate/` can be zipped directly for `cannbench.com`.

## 2. Runtime Anti-Cheat Guard

- Core compute must execute on the target NPU via your custom kernel (Triton Ascend or Ascend C).
- Copying bulk tensors to CPU and back, or calling intercepted PyTorch compute ops (e.g. `torch.matmul`, `torch.nn.functional.silu`, `softmax`, `rms_norm`, `linear`), is rejected at runtime. Tensor metadata/view ops (`reshape`, `view`, `chunk`, `contiguous`) and output allocation (`torch.empty`, `torch.empty_like`) are allowed.

## 3. Evaluation Stages & Evidence Layout

Each `c2kernel eval candidates/<name>` run executes **compile -> correctness (against `golden.py`) -> performance** on the remote NPU card and archives immutable evidence under `runs/<run_id>/`:

- `c2kernel show <run_id>`: `status` (`passed`, `eval_failed`, or `infra_error`), `overall_score`, `avg_speedup`, `passed_cases`, `total_cases`, and `error`.
- `runs/<run_id>/evidence/reports/cann_*_eval_*.{md,json}`: per-case MERE/MARE accuracy errors, failure reasons, `elapsed_us`, and `op_times.device_kernels`.
- `runs/<run_id>/evidence/build/_compile.log`: compiler output when emitted.
- `runs/<run_id>/evidence/prof_data/**/{kernel_details.csv,api_statistic.csv,op_summary_*.csv}`: NPU kernel profiling tables.
- `runs/<run_id>/evidence/logs/{stdout.log,stderr.log}`: evaluator stdout/stderr logs.
