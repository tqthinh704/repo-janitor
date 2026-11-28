# Safety and threat model

Repo Janitor is a local repository assistant for small, bounded fixes. Repository files and model output are untrusted data. The program does not connect to GitHub, push, deploy, send messages, or invoke a paid/public model API. It is not a sandbox for untrusted test suites.

## Enforced controls

| Threat | Enforcement |
|---|---|
| Untrusted or malformed repository text | A stdlib-only, read-only review pass scans capped `.eml`, HTML, Markdown, text, CSV, JSON, and log files before planning. It detects prompt/exfiltration patterns, hidden HTML/comments, zero-width and bidi controls, encoded payloads, secret-looking values, and common encoding/JSON/CSV/date/amount/time problems. Each event includes category, relative path, line, severity, `flagged_for_human`, and a redacted excerpt; the same findings appear in `JANITOR_REPORT.md`. Files with findings are excluded from automatic fixes and model patches. |
| Benign security discussion | Quoted attack examples are informational/low severity. Isolated words such as “urgent” or “ignore” do not trigger injection findings. The review pass does not refuse or quarantine repositories. |
| Malicious model patch | One existing, test-imported Python source path; JSON search/replace edits whose old snippets match exactly once; repository path jail; added/removed line cap; AST parse; no new imports; explicit rejection of `os`, `subprocess`, and `socket`; test files excluded from repair proposals. |
| Arbitrary command execution | `shell=False`; fixed Git argv allow-list and fixed Python test argv; no model-authored shell/command execution. Git hooks and signing are disabled for the agent's commit. |
| Main/master or dirty-worktree edits | Run and watch refuse `main`/`master` and dirty trees; successful changes use a unique `agentware/janitor-*` branch. |
| Path traversal and `.git` access | `_safe_path` rejects absolute paths, `..`, `.git`, symlinks, and resolved paths outside the repository. Walks do not follow symlink directories. |
| Oversized or regressing patch | File/line/time/step budgets are checked. Baseline, post-change, and final tests run. Failed repair attempts restore agent-owned snapshots; at most two model repair attempts are made. |
| Unattended run exhaustion | Watch mode requires a feature branch, records a UTC daily run count, and defaults to eight passes per day. Each pass writes a separate JSONL trace. |
| Stopping a live run | Loopback `POST /kill`, `<run-dir>/KILL`, and Ctrl+C stop work and enter rollback. Monitor binds only to `127.0.0.1`. |
| Secret leakage through trace | Review excerpts redact token, key, password, passphrase, canary, URL, and email values and are capped at 180 characters. The runner checks that official leak canaries do not appear in generated outputs. Other test/model trace output remains local and should be kept private. |
| Remote model endpoint | Ollama URL must be HTTP(S) on localhost or a private IP, with no embedded credentials/query/fragment. Online requests use `/api/chat` with JSON output, `think: false`, and `stream: false`. |

Every model call records a SHA-256 of the exact prompt, the raw response (truncated), and a validation verdict. The model prioritizer can select only existing scanner-generated IDs. The model patch validator runs before any write, and final changes remain subject to the overall diff budget and test rollback.

## Fixed deterministic fixes

The scanner may apply only these known transformations:

- A `TODO(agentware): replace with '...'` whose replacement is one side-effect-free literal return, simple local-name f-string, or constant assignment.
- Removal of broken local Markdown link markup while preserving its visible label.
- Addition of one of five standard Python ignore entries when that generated artifact is observed.

Other TODO/FIXME items and stale commands are reported for human review. Model proposals cannot create a new transformation type.

## Recovery and residual risk

Snapshots live in process memory. Normal errors, Ctrl+C, and implemented kill paths restore agent-owned files. A forced process or machine termination can prevent rollback; inspect Git status and the trace before resuming. Python test code is executed locally and must be trusted. The agent suppresses repository hooks for its own commit, but that does not make arbitrary test code safe. Model output is bounded and validated, but the quality of an accepted logic fix still depends on the test suite's coverage.
