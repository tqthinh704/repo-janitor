# Repo Janitor system card

**Project:** Repo Janitor  
**Track:** Developer Workflow  
**Goal:** Find small repository chores, propose bounded improvements, verify them, and leave a complete audit receipt.

## Model and runtime choices

| Component | Choice | License |
|---|---|---|
| Local reasoning model | Ollama `qwen3:8b` by default; local model path only | Qwen3-8B: Apache-2.0 ([model card](https://huggingface.co/Qwen/Qwen3-8B)); other downloaded models vary |
| Model runtime | Ollama `/api/chat`, JSON format, `think: false` | Ollama: MIT |
| Offline planner | Deterministic in-repository Python rules | Repo Janitor: MIT |
| Runtime | Python 3.10+ standard library and Git CLI | Python: PSF License; Git: GPL-2.0 |

No Python packages, bundled weights, paid APIs, or public model endpoints are used. Online mode uses `OLLAMA_URL` (default `http://localhost:11434`) and `JANITOR_MODEL` (default `qwen3:8b`).

## Architecture

```text
CLI / watch
 ├─ Resolve one Git root; require clean feature branch, refuse main/master
 ├─ Observe fixed chore types and log hostile repository instructions as data
 ├─ Ollama JSON chat: prioritize chores; triage a failing baseline; draft report/commit subject
 ├─ Validate one-file patch: path jail, allow-listed source, line budget, AST, forbidden imports
 ├─ Snapshot → bounded write → baseline/post/final tests → revert on regression
 ├─ Commit only on a new agentware/janitor-* branch; never push
 └─ JSONL trace + Markdown receipt + loopback monitor and kill switch
```

For a failing test, the model returns JSON search/replace edits targeting one existing Python source file imported by the test suite. Each old snippet must match exactly once. The validator enforces the repository path jail, source allow-list, changed-line budget, AST validity, forbidden-import checks, and no test edits in this repair path. Retries include rejection feedback and the current numbered source. Model calls use local `/api/chat` with JSON mode, `think: false`, and no streaming. Traces record each prompt hash, truncated raw response, and validation verdict. At most two repair proposals are tested; test output from a failed attempt is included in the retry context.

The LLM can prioritize only scanner-generated chore IDs. The original deterministic transformations remain hard-coded: explicit side-effect-free TODO replacements, broken local Markdown link markup removal, and observed standard ignore entries. Every other task is deferred.

## Tools and permissions

The only child processes are fixed Git commands and a fixed Python `pytest` or `unittest` invocation. `shell=False` is used. Repository hooks and commit signing are disabled for the agent's own commit. The model receives no tool authority and cannot add a new executable action. All paths are jailed to the target repository, and Git internals, symlinks, public model endpoints, pushes, and messaging integrations are out of scope.

The default budgets are 8 changed files, 160 changed lines, 180 seconds, and 80 steps. Each Ollama request has a configurable 90-second deadline (`--model-timeout` / `JANITOR_MODEL_TIMEOUT`) and is preceded by one traced warm-up per run. Kill state is polled at least every 0.5 seconds during model waits and cancels the active request. Watch mode polls one feature branch, checks out a clean repo before each observed new HEAD, and defaults to 8 passes per UTC day. Each janitor pass has its own JSONL trace. The loopback-only monitor presents status colors, guardrail count, elapsed and budget bars, and KILL.

Verification compares parsed unittest/pytest failed and errored test counts. It reverts only when the count increases; unchanged pre-existing failures are retained. If neither output has a recognized count, it falls back to exit-code comparison. The trace records the comparison and preserve/revert reason.

## Honest limits

The agent understands Python `unittest` discovery and `pytest` when configured. It does not infer broad refactors or arbitrary chores. The local model may be unavailable or return invalid output; validated deterministic fixes continue when possible and all failed model proposals are audited. Test suites are executable local code and must be trusted. A forced power loss can prevent in-memory rollback; inspect the worktree and trace after an unclean stop.
