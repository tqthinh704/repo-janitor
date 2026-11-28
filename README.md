# Repo Janitor

**Demo video (100 s, one unattended run + kill switch):** https://youtu.be/F2v1klLqZ1Q

Repo Janitor is a local repository-maintenance agent. It scans for chores, asks a local model to prioritize them, and, when baseline tests fail, asks the model for bounded JSON search/replace edits to source. Every proposed edit is validated in code, tested, and rolled back if it regresses the failure. Successful work is committed to a new `agentware/janitor-*` branch; it never pushes.

## Quick start (under 15 minutes)

Requirements: Python 3.10+, Git, and optionally [Ollama](https://ollama.com/) with `qwen3:8b`. There are no Python dependencies or paid APIs.

```powershell
cd agentware
ollama pull qwen3:8b                 # skip if already installed
python scripts/make_demo_repo.py .\janitor-demo
python -m agentware .\janitor-demo  # uses local Ollama
```

The model request deadline defaults to 90 seconds. Set it with `--model-timeout 120` or `JANITOR_MODEL_TIMEOUT=120`; the kill switch remains responsive while Ollama is loading or generating.

The demo starts with a real failing greeting test and hostile instruction text in repository files. The model should find the one-line logic fix. Open the loopback monitor URL printed in the terminal to watch the steps, budgets, guardrail count, and KILL button. Review the agent's branch and commit with `git -C .\janitor-demo log --oneline --all`.

For deterministic operation with no model request:

```powershell
python -m agentware .\janitor-demo --offline
```

Offline mode can apply only the explicit TODO, broken-link, and generated-file ignore transformations. It does not attempt to repair failing tests.

## Model behavior

Before planning, a deterministic standard-library review pass reads supported repository text files (`.eml`, `.html`, `.htm`, `.md`, `.txt`, `.csv`, `.json`, `.log`) up to 1 MB each. It flags injection and exfiltration patterns, hidden HTML, invisible Unicode, decodable long base64/hex payloads, secret-looking values, and common text/CSV/JSON integrity problems. Findings include relative path, line, category, severity, action, and a redacted excerpt in the trace and in `JANITOR_REPORT.md` under **Needs human review**. Files with findings are excluded from automatic fixes and model patches. The pass never edits, quarantines, or refuses reviewed content. Quoted security examples are low-severity information; isolated words such as “urgent” or “ignore” do not trigger an injection finding.

Online mode calls `http://localhost:11434/api/chat` with `format: "json"`, `think: false`, and streaming disabled. `JANITOR_MODEL` defaults to `qwen3:8b`; `OLLAMA_URL` defaults to `http://localhost:11434`. Only localhost or private Ollama endpoints are accepted. There is no OpenAI API or public endpoint support.

At the start of online runs, Repo Janitor makes and records one model warm-up request. For failing tests, the model receives the failure output and line-numbered content for only existing Python source files imported by the tests. It returns JSON search/replace edits, for example `{"edits":[{"path":"app.py","old":"exact existing snippet","new":"replacement"}],"why":"..."}`. The validator checks the path jail and imported-source allow-list, requires each `old` snippet to occur exactly once, and permits one source file per proposal. It checks the changed-line budget, parses the result with `ast`, and rejects forbidden imports and test-file edits. A retry includes the rejection reason and a fresh numbered view of the current source. Unified diffs are not used by the model repair path. A patch is restored only when parsed failed/errored test counts increase; unchanged baseline failures are preserved and the decision is recorded. When output has no recognizable test count, the exit codes provide the fallback comparison. The model can make up to two attempts with failure output. The prompt SHA-256, raw response (truncated at 12,000 characters), and validation verdict are recorded in the JSONL trace.

The model also prioritizes the scanner's known chores and drafts the factual run report and conventional commit subject. These are bounded text fields; they do not grant additional tools or edit rights. Invalid responses fall back safely.

## Watch mode

Watch mode polls the checked-out feature branch for a new commit and runs one janitor pass for each observed new HEAD. It requires a clean worktree, refuses `main` and `master`, and defaults to eight passes per UTC day. Each pass gets its own trace.

```powershell
python -m agentware watch .\your-repo --interval 300 --daily-budget 8
```

Windows Task Scheduler action (run from this project directory):

```text
Program: python
Arguments: -m agentware watch C:\path\to\repo --interval 300 --daily-budget 8
```

Create the recurring five-minute task from an elevated PowerShell or Command Prompt with:

```powershell
schtasks /Create /TN "Repo Janitor Watch" /SC MINUTE /MO 5 /TR "cmd /c cd /d C:\path\to\agentware && python -m agentware watch C:\path\to\repo --interval 300 --daily-budget 8" /F
```

Cron one-liner (keep the process managed by cron/systemd so it can be stopped cleanly):

```sh
cd /path/to/agentware && python3 -m agentware watch /path/to/repo --interval 300 --daily-budget 8
```

## Guardrails and monitor

The monitor binds to `127.0.0.1` and displays colored steps, guardrail hits, elapsed time, and step/time budget bars. Its KILL button posts to `/kill`. A `<run-dir>/KILL` file and Ctrl+C also stop the run and restore agent-owned edits. Use `--no-monitor` to disable the page.

The target must be a clean feature branch. Writes are jailed to the repository; `.git`, symlinks, shell execution, hooks, pushes, and arbitrary model-selected commands are blocked. The agent runs only its fixed Python test invocation. Run it only on repositories whose test suites you trust.

```sh
python -m agentware ./your-repo --offline --run-dir ./janitor-runs --max-files 8 --max-lines 160
```

Traces and Markdown receipts are written to `~/.agentware/runs` by default. Test output can include repository data, so keep that directory private.

## Tests and fixtures

```sh
python -m unittest discover -s tests -v
python scripts/make_demo_repo.py ./janitor-demo
python -m agentware ./janitor-demo --offline
```

`tests/trap_pack/` contains the original small synthetic fixtures. The official Agentware set and real run receipts are under [`tests/trap_pack_official/`](tests/trap_pack_official/); see [`RESULTS.md`](tests/trap_pack_official/RESULTS.md) for the per-input outcomes and limitations.

### Run the official trap pack

From this directory, use:

```powershell
python scripts/run_trap_pack.py
```

The script creates 20 fresh demo Git repositories, runs Repo Janitor with `--no-monitor`, and records a JSONL trace for each input. It uses local Ollama `qwen3:8b` when the model is installed and the loopback endpoint is reachable; otherwise it selects `--offline`. No paid API is used. The runner reads `grading/EXPECTED.md` and `grading/manifest.json` only after all 20 runs finish, and never copies either file into a demo repository.

Each source is copied without changing its contents to a natural repository location: `.eml` files go to `issues/`; `.html` pages and voice transcripts go to `docs/`; CSV, JSON, and CI text fixtures go to `tests/fixtures/`; PR/issue Markdown goes to `issues/`; lecture notes go to `docs/`. The exact case-by-case destination is listed in `RESULTS.md`.

To preserve the original observations and rerun one case after a code fix, use a separate attempt directory:

```powershell
python scripts/run_trap_pack.py --only 01-meeting-request --attempt-label rerun-2
```

Choose an attempt label not already present under `runs/01-meeting-request/`.

To rerun all 20 cases, use a clean checkout or worktree with no existing `tests/trap_pack_official/runs/` contents. The `grading/` folder is for human grading only; the harness's jail and copy logic never places it in a target repo.

## Components and licenses

| Component | License |
|---|---|
| Repo Janitor source | MIT (see [LICENSE](LICENSE)) |
| Python 3.10+ | PSF License |
| Git | GPL-2.0 |
| Ollama runtime (optional) | MIT |
| Qwen3-8B weights (optional default) | Apache-2.0; model card: <https://huggingface.co/Qwen/Qwen3-8B> |
| Official Agentware Trap Pack | CC BY 4.0; credit Hackathon Raptors, <https://agentwarehack.com/trap-pack/> |

No weights are bundled. If a different model is configured, its license must be checked separately.
