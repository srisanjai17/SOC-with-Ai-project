"""
SOC with AI — one-command development setup.

Installs everything a fresh checkout needs to develop, test and lint:

    1. Runtime dependencies        requirements.txt
    2. Dev dependencies             requirements-dev.txt
    3. Playwright Chromium          browser binary for E2E tests
    4. Git hooks                    pre-commit + commit-msg (Conventional Commits)

Usage:
    python scripts/setup_dev.py              # full setup (default)
    python scripts/setup_dev.py --venv .venv # create/use a virtualenv first
    python scripts/setup_dev.py --no-browser # skip the Chromium download
    python scripts/setup_dev.py --skip-deps  # only install Git hooks
    python scripts/setup_dev.py --check      # dry run: print the plan, change nothing

Installs into the active interpreter unless --venv is given.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BLUE = "\033[0;34m"
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
RED = "\033[0;31m"
NC = "\033[0m"

# Windows consoles often default to cp1252; fall back gracefully rather
# than crashing on any non-ASCII output.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def banner(text: str) -> None:
    print(f"\n{BLUE}== {text} =={NC}")


def step(plan: bool, label: str, command: list[str]) -> None:
    if plan:
        print(f"{YELLOW}would run:{NC} {' '.join(command)}")
        return
    print(f"{YELLOW}> {label}{NC}")
    subprocess.check_call(command)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Bootstrap the SOC with AI development environment.",
    )
    parser.add_argument(
        "--venv",
        metavar="DIR",
        default=None,
        help="Create (if missing) and use a virtualenv at DIR, e.g. .venv",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Skip downloading the Playwright Chromium browser binary",
    )
    parser.add_argument(
        "--skip-deps",
        action="store_true",
        help="Only install Git hooks; do not touch Python packages",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Dry run: print the plan without executing anything",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    mode = "PLAN (no changes)" if args.check else "SETUP"
    print(f"{BLUE}========================================{NC}")
    print(f"{BLUE}  SOC with AI - Development Setup ({mode}){NC}")
    print(f"{BLUE}========================================{NC}")

    if not (ROOT / "requirements.txt").exists():
        print(f"{RED}requirements.txt not found — run from the repository root.{NC}")
        return 1

    # Resolve the interpreter that will install and run everything.
    python = Path(sys.executable)
    venv_python: Path | None = None
    if args.venv:
        venv_python = Path(args.venv)
        if not venv_python.is_absolute():
            venv_python = ROOT / venv_python
        if sys.platform == "win32":
            venv_python = venv_python / "Scripts" / "python.exe"
        else:
            venv_python = venv_python / "bin" / "python"
        if not args.check and not venv_python.exists():
            banner("Creating virtualenv")
            subprocess.check_call([str(python), "-m", "venv", str(Path(args.venv)
                                 if Path(args.venv).is_absolute()
                                 else ROOT / args.venv)])
        python = venv_python

    py = str(python)
    plan = args.check

    if not args.skip_deps:
        banner("Step 1/3 — Dependencies")
        step(plan, "Upgrade pip", [py, "-m", "pip", "install", "--upgrade", "pip"])
        
        # Use lockfiles for reproducible installs if available
        if (ROOT / "requirements.lock").exists():
            step(plan, "Install runtime dependencies (locked)",
                 [py, "-m", "pip", "install", "-r", str(ROOT / "requirements.lock")])
        else:
            step(plan, "Install runtime dependencies",
                 [py, "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")])
        
        if (ROOT / "requirements-dev.lock").exists():
            step(plan, "Install dev dependencies (locked)",
                 [py, "-m", "pip", "install", "-r", str(ROOT / "requirements-dev.lock")])
        else:
            step(plan, "Install dev dependencies",
                 [py, "-m", "pip", "install", "-r", str(ROOT / "requirements-dev.txt")])

        banner("Step 2/3 — Playwright Chromium (E2E tests)")
        if args.no_browser:
            print(f"{YELLOW}skipped (--no-browser). Run later with:{NC} "
                  f"python -m playwright install chromium")
        else:
            if not args.check and not shutil.which("playwright"):
                print(f"{YELLOW}> playwright CLI not on PATH; using python -m playwright{NC}")
            step(plan, "Download Chromium for Playwright",
                 [py, "-m", "playwright", "install", "chromium"])

    banner("Step 3/3 — Git hooks")
    if not (ROOT / ".githooks").is_dir():
        print(f"{RED}.githooks/ not found — nothing to install.{NC}")
        return 1
    step(plan, "Install pre-commit + commit-msg hooks",
         [py, str(ROOT / "scripts" / "install_git_hooks.py")])

    if plan:
        print(f"{GREEN}Plan complete - re-run without --check to execute.{NC}")
    else:
        print(f"{GREEN}Development environment ready.{NC}")
        print("  Next steps:")
        print("    - Run tests:        python -m pytest tests/ --ignore=tests/e2e")
        print("    - Run E2E tests:    python -m pytest tests/e2e/")
        print("    - Lint:             ruff check src/")
        print("    - Start the server: python -m uvicorn src.api.routes:app "
              "--host 127.0.0.1 --port 8002")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
