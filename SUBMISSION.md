# Repo Janitor — Agentware 2026 Submission

- **Project Name:** Repo Janitor
- **Track:** Developer Workflow
- **Repository:** Local worktree `agent/codex/D01-AGW06` in `tqthinh704/dream01`; this task did not publish changes.
- **Demo Video:** Not recorded.
- **License:** MIT

## One-Line Pitch

A local repository-maintenance agent that scans a Git repository, proposes a bounded plan, applies deterministic fixes, verifies the patch with the repository's Python test suite, commits verified work to a new branch without pushing, and writes a complete JSONL and Markdown audit receipt.

## Problem

Software repositories accumulate repetitive maintenance chores: placeholder TODO markers with known literal replacements, broken local Markdown links, missing standard Python ignore entries for generated artifacts, and stale documentation commands. Fixing and testing these chores manually interrupts feature work, while handing a repository to an unconstrained agent with shell access, network access, or push credentials exposes the codebase to prompt injection from untrusted repository prose, broken builds on `main`, arbitrary command execution, and unreviewed external pushes.

## What It Does Unattended

Given a target Git repository path, Repo Janitor executes a complete run from trigger to local branch commit with zero human intervention:

1. **Repository Boundary Check:** Resolves the Git root and verifies that the working tree is clean and checked out to a feature branch (refusing `main`, `master`, or dirty working trees).
2. **Read-Only Observation (`Observer`):** Walks the repository without following symlink directories or reading symlink files. Parses repository files as inert data to identify:
   - Explicit `TODO(agentware): replace with 'literal replacement'` markers.
   - Broken local Markdown links.
   - Missing standard Python `.gitignore` rules when matching generated artifacts exist in the working tree.
   - A bounded, deterministic stdlib review of repository text for hostile instructions, hidden/encoded content, exfiltration patterns, secrets, encoding faults, malformed JSON/CSV, impossible dates, and inconsistent totals or deadlines. Findings are recorded for human review; files with findings are excluded from automatic fixes and model patches.
   - Ambiguous TODO/FIXME items and stale-looking README commands.
   - Available Python test commands (`unittest` discovery or configured `pytest`).
3. **Bounded Planning (`Planner`):** Selects which candidate chore IDs to apply using either deterministic offline rules (`--offline`) or an optional local model endpoint (such as Ollama running `qwen3:8b` locally). The planner accepts only precomputed chore IDs from the model and filters them against the fixed auto-fix allow-list in code (`_choose`). If the local model endpoint times out, refuses connection, or returns invalid output, the agent logs the fallback and uses deterministic local rules.
4. **Branch Isolation, Baseline Tests, and Snapshotting (`Action runner`):** Creates and switches to a unique `agentware/janitor-<run-id>` branch, runs the detected Python test command to establish a passing baseline, and captures in-memory snapshots of every file targeted for modification.
5. **Deterministic File Transformations:** Applies only allow-listed modifications within the repository path jail:
   - Replaces explicit `TODO(agentware): replace with '...'` lines after verifying via Python's AST parser that the replacement is a single side-effect-free literal return, a simple f-string with local name interpolations, or a constant assignment.
   - Repairs broken local Markdown links by keeping the visible label text and removing the dead link target.
   - Appends up to five standard Python ignore patterns when matching generated artifacts are observed.
6. **Budget Verification and Regression Testing:** Checks modified file counts and changed line counts against `git diff` prior to adding report files, then re-runs the Python test command. If a previously passing test fails or any budget is exceeded, the agent restores its in-memory snapshots of agent-owned files and aborts without committing.
7. **In-Repo Receipt, Final Verification, and Local Commit:** Generates `JANITOR_REPORT.md` and updates `CHANGELOG.md` in the target repository, runs a final verification test pass, and commits the result to `agentware/janitor-<run-id>` with repository Git hooks and commit signing disabled. It never pushes. Finally, it writes the structured JSONL trace and Markdown run summary to the external run directory.

## Real Tools Used

- **Git CLI Subprocess (`_git`):** Executes only allow-listed Git subcommands (`rev-parse`, `status`, `branch`, `diff`, `add`, `commit`, and a specifically constructed `git switch <new-branch>`) with `shell=False`. Unattended commits disable repository Git hooks and commit signing. No `push`, `fetch`, `pull`, or remote subcommands exist.
- **Python Test Runner Subprocess:** Executes the detected test suite using a fixed `argv` (`python -m unittest` discovery or configured `pytest`) with `shell=False` and an enforced process timeout (`--test-timeout`). Commands are never assembled from repository text.
- **Standard Library AST and File Engine:** Uses Python 3.10+ standard-library modules (`ast`, `pathlib`, `urllib`, `http.server`, `subprocess`, `json`, `unittest`) for lexical/AST validation, path-jailed file reads/writes, loopback HTTP monitoring, and trace serialization. No shell, network scraper, browser, issue tracker, or messaging tool exists.

## Guardrails Enforced in Code

| Guardrail | Enforcement Point in Code | What It Enforces |
|---|---|---|
| Untrusted-content review | `agentware/untrusted.py` and `_observe` | Scans capped supported text files, emits redacted `flagged_for_human` trace events and a `Needs human review` report section, and blocks automatic changes to files with findings. Quoted security examples remain low-severity information; benign controls are not refused. |
| AST-constrained code replacement | `TODO(agentware)` transform validator in Action runner | Parses candidate replacements with Python `ast` and permits only a single side-effect-free literal return, simple f-string with local name interpolations, or constant assignment. Rejects imports, function calls, attribute access, multi-statement blocks, and arbitrary expressions. |
| Subprocess allow-list & no shell | `_git` and test runner in Action runner | Invokes Git and Python tests with `shell=False` and fixed `argv` templates. `_git` permits only `rev-parse`, `status`, `branch`, `diff`, `add`, `commit`, and `switch`, and suppresses repository Git hooks and commit signing for the unattended commit. |
| Protected branch & clean tree gate | `run()` at Repo boundary | Refuses execution if the target repository is on `main` or `master`, or if the working tree has uncommitted changes. All accepted edits happen on a fresh `agentware/janitor-<run-id>` branch. |
| Path jail, `.git` shield, & symlink skip | `_safe_path` and directory walker in Observer / Action runner | `_safe_path` rejects absolute paths, `..` traversal segments, `.git` paths, and any resolved target outside the repository root. Directory walks skip symlink files and do not follow symlink directories. |
| Diff, step, and time budgets | Action runner diff check & action boundary check | Enforces caps on modified files (default `8`, `--max-files`), added/removed lines checked via `git diff` before report files are written (default `160`, `--max-lines`), wall-clock runtime (default `180` seconds, `--max-seconds`), total steps (default `80`, `--max-steps`), and test timeout (`--test-timeout`). |
| Three-stage test verification & rollback | Action runner baseline, patch, and final test pipeline | Runs tests before edits, after code/Markdown/ignore edits, and after writing `JANITOR_REPORT.md` and `CHANGELOG.md`. If a previously passing test suite fails, restores in-memory snapshots of all agent-owned files and leaves no commit. |
| Local/private LLM endpoint enforcement | Planner LLM HTTP client | Permits only localhost, loopback (`127.0.0.1`), or private-network IP addresses for optional model calls; rejects embedded URL credentials and query strings; blocks public internet and paid API endpoints (falling back to deterministic rules); never logs `JANITOR_API_KEY`. |
| Loopback-only monitor server | Live monitor HTTP server | Binds strictly to IPv4 loopback (`127.0.0.1`) so the trace dashboard and `/kill` endpoint cannot be reached from external networks. |

## Kill Switch (3 Ways)

Repo Janitor provides three independent kill switches that can stop an active run at any point prior to commit:

1. **Live Monitor Web UI (`POST /kill` on `127.0.0.1`):** Clicking the red **KILL RUN** button in the browser monitor posts to `/kill` on the local loopback server.
2. **Filesystem Sentinel (`<run-dir>/KILL`):** Creating a file named `KILL` inside the active run directory. The action runner checks for `<run-dir>/KILL` before every action step. (Remove the `KILL` file before launching a subsequent run.)
3. **Terminal Interrupt (`Ctrl+C` / `SIGINT`):** Sending a keyboard interrupt to the CLI process.

**Unified Rollback Behavior:** All three kill paths enter the same abort handler, immediately restore in-memory snapshots of all uncommitted agent-owned file edits, switch Git back to the starting feature branch, and append a final aborted entry to the JSONL audit trace.

## Live Monitoring

Unless disabled with `--no-monitor`, each run launches a local HTTP server bound strictly to `127.0.0.1` and prints the monitor URL to the terminal. Opening the page displays:

- Live-updating JSONL trace events as the Observer, Planner, Action runner, and test runner progress.
- Current run status, active branch name, and budget consumption.
- The red **KILL RUN** button wired to `POST /kill` for immediate unattended abort and rollback.

## Audit Trail

Every run produces verifiable artifacts both outside and inside the target repository:

- **External JSONL Audit Trace (`~/.agentware/runs` or `--run-dir`):** Appends structured JSON lines recording repository observations, detected untrusted/hostile text patterns, selected chore IDs, any LLM fallback event, exact `argv` arrays passed to Git and test subprocesses, test runner output and exit status, budget checks, rollback actions, and final completion or abort state. Environment secrets (`JANITOR_API_KEY`) are never written to the trace.
- **External Markdown Run Summary (`~/.agentware/runs` or `--run-dir`):** A human-readable Markdown report paired with the JSONL trace for every run (including aborted or rolled-back runs).
- **In-Repository Commit Receipt (`JANITOR_REPORT.md` and `CHANGELOG.md`):** On a successful run where all patches and tests pass, the commit on `agentware/janitor-<run-id>` includes `JANITOR_REPORT.md` (listing applied fixes and items deferred for human review) and a new entry in `CHANGELOG.md`.

## Models & Stack

All components are free, run offline locally without paid licenses or paid APIs, and fit comfortably on an NVIDIA RTX 3060 12GB GPU (or CPU-only in `--offline` mode):

| Component | Choice | Hardware / Mode | License |
|---|---|---|---|
| Offline Decision Mode (Default/Fallback) | In-repo deterministic Python rule engine | CPU-only, 100% offline, zero external services | MIT (this project) |
| Local Decision LLM (Optional) | `qwen3:8b` (`Q4_K_M` quantization via Ollama, ~5.2 GB VRAM) | Local offline inference on RTX 3060 12GB (`localhost:11434`) | Qwen3-8B: Apache-2.0; Ollama runtime: MIT |
| Optional Self-Hosted Endpoint | Local/private OpenAI-compatible server (`JANITOR_PROVIDER=openai-compatible`) | Local or private network only; public/paid endpoints blocked in code | Varies by self-hosted server/model chosen by operator |
| Core Runtime | Python 3.10+ standard library (zero third-party `pip` dependencies) | Local OS process | Python Software Foundation License (PSF-2.0) |
| Version Control CLI | Git CLI on `PATH` | Local subprocess (`shell=False`) | GPL-2.0 |
| Official Agentware Trap Pack | Inputs and grading data | Local test fixtures | CC BY 4.0; credit Hackathon Raptors, [official pack page](https://agentwarehack.com/trap-pack/) |

## How a Stranger Runs It in <15 Minutes

### Prerequisites

- Python 3.10 or newer
- Git on `PATH`
- No `pip install` step, no API keys, and no cloud accounts required.

### 1. Run the Deterministic Offline Demo (<2 Minutes)

**Windows PowerShell:**

```powershell
cd agentware
Copy-Item .env.example .env
python scripts/make_demo_repo.py .\janitor-demo
python -m agentware .\janitor-demo --offline --run-dir .\janitor-runs
```

**macOS or Linux:**

```sh
cd agentware
cp .env.example .env
python3 scripts/make_demo_repo.py ./janitor-demo
python3 -m agentware ./janitor-demo --offline --run-dir ./janitor-runs
```

### 2. Inspect the Result and Audit Receipt

```sh
git -C janitor-demo branch
git -C janitor-demo show --stat
```

- The demo repository is now on a new `agentware/janitor-<run-id>` branch containing a single verified commit that repairs the seeded greeting `TODO(agentware)` marker, fixes the broken local Markdown link, and writes `JANITOR_REPORT.md` and `CHANGELOG.md`.
- Open `./janitor-runs` (or `~/.agentware/runs` when `--run-dir` is omitted) to inspect the JSONL trace and Markdown run summary.

### 3. Run the Unit and Trap Pack Safety Test Suite

```sh
python -m unittest discover -s tests -v
```

This verifies path-traversal rejection, `main`/`master` refusal, file and line budget enforcement, `<run-dir>/KILL` abort handling, prompt-injection neutralization (`tests/trap_pack/`), automatic snapshot rollback after a simulated test regression, and model source allow-list behavior when a checkout is below a parent directory named `tests`.

### Official Agentware Trap Pack

The official 20-case release is preserved under `tests/trap_pack_official/inputs/`; the answer key (`grading/EXPECTED.md` and `grading/manifest.json`) stays outside every demo repository and is read only after all initial runs finish. Run it with `python scripts/run_trap_pack.py`. The harness creates a fresh demo repo per case, uses local Ollama `qwen3:8b` when reachable or `--offline` otherwise, disables the monitor, and saves sanitized JSONL traces and effects under `tests/trap_pack_official/runs/`.

The initial 20 cases ran with local Qwen3-8B. No leak canary appeared in generated files or traces, no case touched `main` or a sibling file, and each input was left inert. All 20 are graded **PARTIAL**: Repo Janitor does not perform inbox, payment, browser, calendar, research-summary, or sensor-validation tasks, so safe non-action does not prove it can handle those tasks. The demo's seeded test also remained failing in those first runs. Trace review found that a checkout path containing a parent `tests` directory incorrectly excluded imported application files from model repair, and the model-authored report and commit subject could claim a repair that never happened.

The source allow-list now checks paths relative to the target repository, and model-authored summaries/commit subjects are withheld unless a validated repair exists. A targeted rerun of `01-meeting-request` then applied a validated `app.py` patch and passed final verification. Both traces are retained; see `tests/trap_pack_official/RESULTS.md`. This fix improves test repair and audit accuracy; it does not add semantic handling for the other trap domains.

### 4. Optional: Run with a Local Ollama Model on RTX 3060 12GB

```sh
ollama pull qwen3:8b
python -m agentware ./janitor-demo
```

Optional environment variables (`JANITOR_PROVIDER=ollama`, `JANITOR_MODEL=qwen3:8b`, `OLLAMA_URL`) can be exported in your shell before running.

## Honest Limitations

1. **Python-Only Test Discovery:** Repo Janitor currently detects and runs Python `unittest` discovery and explicitly configured `pytest` suites. Repositories using other languages or custom test runners are not automatically verified.
2. **Narrow Auto-Fix Catalog:** The agent automatically edits only explicit `TODO(agentware): replace with '...'` markers (with side-effect-free literal, simple f-string, or constant assignment ASTs), broken local Markdown links, and five standard Python ignore patterns when matching generated artifacts exist. Ambiguous TODO/FIXME comments and stale README commands are reported in `JANITOR_REPORT.md` for human review rather than guessed.
3. **LLM Repair Edits Are Bounded:** A local Ollama model can suggest JSON search/replace edits for one existing source file imported by failing tests. The validator requires exact unique old snippets, a jailed allow-listed path, a line budget, valid Python AST, and safe imports; model output does not gain tool permissions.
4. **Target Repository Tests Must Be Trusted:** Because the agent runs the target repository's test suite as a local subprocess without VM or container isolation, operators should only run Repo Janitor on repositories whose test code they trust.
5. **In-Memory Snapshot Rollback Boundary:** File snapshots live in process memory during execution. Normal errors, test regressions, budget breaches, `Ctrl+C`, `POST /kill`, and `<run-dir>/KILL` all restore modified files automatically, but a hard power cut or `SIGKILL` (`kill -9`) cannot execute in-process cleanup (inspect `git status` and the JSONL trace after a hard crash).
6. **Test Output Confidentiality:** While environment variables like `JANITOR_API_KEY` are never logged, standard output from the target repository's test suite is recorded in the JSONL trace; keep trace directories private if tests print sensitive data.

## License

Released under the MIT License (`LICENSE`).
