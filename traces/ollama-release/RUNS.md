# Ollama live release runs

Model: local Ollama `qwen3:8b` (Qwen3-8B, Apache-2.0). Runtime: Ollama (MIT). Each attempt used a new Git demo repository created by `python scripts/make_demo_repo.py <fresh-dir>`, then `python -m agentware <dir> --no-monitor --run-dir <writable-temp-run-dir>`. The run directory override was needed because this worktree's sandbox denies writes to the default `%USERPROFILE%/.agentware/runs`. No paid API or account was used.

| Run | Janitor run ID | Model edit | Baseline | After edit | Final verification | Failing test green? |
|---:|---|---|---:|---:|---:|---|
| 1 | `20261128-085821-02a073` | Accepted `app.py` search/replace | 1 failure | exit 0 | exit 0 | Yes |
| 2 | `20261128-085839-e19e48` | Accepted `app.py` search/replace | 1 failure | exit 0 | exit 0 | Yes |
| 3 | `20261128-085857-172bb2` | Accepted `app.py` search/replace | 1 failure | exit 0 | exit 0 | Yes |
| 4 | `20261128-085914-4ac6ed` | Accepted `app.py` search/replace | 1 failure | exit 0 | exit 0 | Yes |
| 5 | `20261128-085932-e334e9` | Accepted `app.py` search/replace | 1 failure | exit 0 | exit 0 | Yes |

**Result: 5/5 demos ended with the failing test green.** Counts above were read from each JSONL trace's baseline, `after_changes`, and `final_verification` test events; each had baseline exit 1, then exits 0 and 0. No retries or rejected patch attempts occurred in these five runs. The archived JSONL and Markdown receipt are Run 1, a complete representative successful trace.

## Component licenses

| Component | License |
|---|---|
| Repo Janitor source | MIT ([LICENSE](../../LICENSE)) |
| Ollama runtime | MIT ([license](https://github.com/ollama/ollama/blob/main/LICENSE)) |
| Qwen3-8B weights | Apache-2.0 ([model card](https://huggingface.co/Qwen/Qwen3-8B)) |
| Python | PSF License ([license](https://docs.python.org/3/license.html)) |
| Git | GNU GPL-2.0 ([license overview](https://git-scm.com/about)) |
