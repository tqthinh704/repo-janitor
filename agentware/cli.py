from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from .core import Config, Janitor, JanitorError


def load_local_env() -> None:
    """Read simple KEY=VALUE settings from this application directory's .env."""
    allowed = {"JANITOR_PROVIDER", "JANITOR_MODEL", "JANITOR_MODEL_TIMEOUT", "OLLAMA_URL", "JANITOR_OPENAI_BASE_URL", "JANITOR_API_KEY"}
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not env_file.is_file():
        return
    for row in env_file.read_text(encoding="utf-8").splitlines():
        line = row.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name, value = name.strip(), value.strip().strip("\"'")
        if name in allowed:
            os.environ.setdefault(name, value)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="repo-janitor", description="Audit and safely fix obvious local repository chores")
    p.add_argument("repo", nargs="?", default=".", help="Git repository root")
    p.add_argument("--offline", action="store_true", help="Use deterministic rules only; never call an LLM")
    p.add_argument("--dry-run", action="store_true", help="Scan and plan without changing the repository")
    p.add_argument("--run-dir", default=os.getenv("JANITOR_RUN_DIR", "~/.agentware/runs"), help="Trace and KILL file directory")
    p.add_argument("--no-monitor", action="store_true", help="Disable loopback monitor HTTP server")
    p.add_argument("--max-files", type=int, default=8)
    p.add_argument("--max-lines", type=int, default=160)
    p.add_argument("--max-seconds", type=int, default=180)
    p.add_argument("--max-steps", type=int, default=80)
    p.add_argument("--test-timeout", type=int, default=45)
    p.add_argument("--model-timeout", type=float, default=float(os.getenv("JANITOR_MODEL_TIMEOUT", "90")), help="Maximum seconds for each local model response")
    return p


def watch_main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="repo-janitor watch", description="Poll one feature branch and run once for each new HEAD")
    p.add_argument("repo", help="Git repository root")
    p.add_argument("--interval", type=int, default=300, help="Polling interval in seconds")
    p.add_argument("--daily-budget", type=int, default=8, help="Maximum janitor passes per UTC day")
    p.add_argument("--run-dir", default=os.getenv("JANITOR_RUN_DIR", "~/.agentware/runs"))
    p.add_argument("--offline", action="store_true", help="Use deterministic rules only")
    p.add_argument("--model-timeout", type=float, default=float(os.getenv("JANITOR_MODEL_TIMEOUT", "90")), help="Maximum seconds for each local model response")
    args = p.parse_args(argv)
    if args.interval < 1 or args.daily_budget < 1 or args.model_timeout <= 0:
        p.error("interval, daily budget, and model timeout must be positive")
    repo = Path(args.repo).expanduser().resolve()
    run_dir = Path(args.run_dir).expanduser().resolve()

    def git(*command: str) -> str:
        result = subprocess.run(["git", "-C", str(repo), *command], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=10)
        if result.returncode:
            raise JanitorError("watch git command failed: " + result.stderr.strip())
        return result.stdout.strip()

    if not repo.is_dir():
        p.error("repository path is not a directory")
    branch = git("branch", "--show-current")
    if not branch or branch.lower() in {"main", "master"}:
        p.error("watch requires a checked-out feature branch")
    head = git("rev-parse", "HEAD")
    if git("status", "--porcelain"):
        p.error("watch requires a clean repository")
    run_dir.mkdir(parents=True, exist_ok=True)
    state_path = run_dir / ("watch-" + hashlib.sha256(str(repo).encode("utf-8")).hexdigest()[:12] + ".json")
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if state.get("branch") != branch or state.get("repo") != str(repo):
            state = {"repo": str(repo), "branch": branch, "head": head, "date": "", "runs_today": 0}
    except (OSError, ValueError):
        state = {"repo": str(repo), "branch": branch, "head": head, "date": "", "runs_today": 0}
    print("Watching %s on branch %s every %ss (daily budget %d)" % (repo, branch, args.interval, args.daily_budget), flush=True)
    try:
        while True:
            today = dt.datetime.now(dt.timezone.utc).date().isoformat()
            if state.get("date") != today:
                state["date"], state["runs_today"] = today, 0
            current = git("rev-parse", "refs/heads/" + branch)
            if current != state["head"]:
                if state["runs_today"] >= args.daily_budget:
                    print("Daily run budget reached; waiting for UTC day rollover", flush=True)
                elif git("status", "--porcelain"):
                    print("Worktree is dirty; pass skipped and will retry next poll", flush=True)
                else:
                    if git("branch", "--show-current") != branch:
                        subprocess.run(["git", "-C", str(repo), "switch", branch], check=True, capture_output=True, text=True)
                    result = Janitor(Config(repo=repo, run_dir=run_dir, offline=args.offline, model_timeout=args.model_timeout)).run()
                    state["runs_today"] += 1
                    print("Watch pass %s for %s; trace %s" % (result.get("status"), current, result.get("trace", "unknown")), flush=True)
                    if git("branch", "--show-current") != branch and not git("status", "--porcelain"):
                        subprocess.run(["git", "-C", str(repo), "switch", branch], check=True, capture_output=True, text=True)
                    state["head"] = current
                state_path.write_text(json.dumps(state, indent=2), encoding="utf-8", newline="\n")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("Watch stopped.", flush=True)
        return 0
    except (JanitorError, OSError, subprocess.SubprocessError) as exc:
        print("Repo Janitor watch stopped safely: %s" % exc, file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    load_local_env()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "watch":
        return watch_main(argv[1:])
    args = parser().parse_args(argv)
    if min(args.max_files, args.max_lines, args.max_seconds, args.max_steps, args.test_timeout, args.model_timeout) <= 0:
        parser().error("all budget values must be positive")
    config = Config(repo=Path(args.repo), run_dir=Path(args.run_dir), offline=args.offline, dry_run=args.dry_run,
                    monitor=not args.no_monitor, max_files=args.max_files, max_lines=args.max_lines,
                    max_seconds=args.max_seconds, max_steps=args.max_steps, command_timeout=args.test_timeout,
                    model_timeout=args.model_timeout)
    try:
        janitor = Janitor(config)
        if janitor.monitor:
            # Print monitor URL before the run starts so a second device-local browser can watch it.
            # The actual server starts inside run(); trace contains its URL.
            pass
        result = janitor.run()
        print("Repo Janitor: %s" % result["status"])
        print("Run: %s" % result["run_id"])
        if "branch" in result: print("Branch: %s" % result["branch"])
        if "changed" in result: print("Changed: %s" % (", ".join(result["changed"]) or "none"))
        print("Trace: %s" % result["trace"])
        if "reason" in result: print("Reason: %s" % result["reason"])
        return 0 if result["status"] in {"completed", "no-changes", "no-auto-fixes", "dry-run", "reverted-regression", "reverted-budget"} else 1
    except (JanitorError, OSError, ValueError) as e:
        print("Repo Janitor stopped safely: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
