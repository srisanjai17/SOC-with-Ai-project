"""
SOC with AI — Git hook installer.

Copies every versioned hook in ``.githooks/`` into the Git hooks directory
that actually runs (``.git/hooks`` or the directory configured by
``core.hooksPath``), making them executable. Idempotent — safe to run
after every pull or clone.

Every versioned hook also calls this installer on itself (pre-commit
syncs on every commit, post-commit refreshes after one), so edits to
``.githooks/*`` propagate without a manual reinstall. Only the hook
that is currently executing is skipped (``--exclude NAME``) — Git holds
the running script open and rewriting it mid-run corrupts the commit.

Usage:
    python scripts/install_git_hooks.py [--exclude pre-commit]

Hooks installed:
    commit-msg         validates Conventional Commits format (see .githooks/commit-msg)
    pre-commit         runs automated validation before each commit
    prepare-commit-msg pre-fills the commit type from the branch name (feat/xyz → 'feat: ')
    post-commit        appends timestamp/author/subject to a commit audit log
"""
from __future__ import annotations

import argparse
import filecmp
import shutil
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / ".githooks"


def git(args: list[str]) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=ROOT, text=True, stderr=subprocess.DEVNULL
    ).strip()


def effective_hooks_dir() -> Path:
    """Resolve where Git executes hooks (core.hooksPath wins over .git/hooks)."""
    try:
        hooks_path = git(["config", "core.hooksPath"])
    except subprocess.CalledProcessError:
        hooks_path = ""
    if hooks_path:
        resolved = Path(hooks_path)
        if not resolved.is_absolute():
            resolved = ROOT / resolved
        return resolved
    git_dir = Path(git(["rev-parse", "--git-dir"]))
    if not git_dir.is_absolute():
        git_dir = ROOT / git_dir
    return git_dir / "hooks"


def install_hooks(exclude: list[str] | None = None) -> list[Path] | None:
    """Copy .githooks/* into the effective hooks dir; return paths installed.

    Returns None if the source directory is missing.
    """
    exclude = exclude or []
    if not SOURCE_DIR.is_dir():
        print(f"Error: {SOURCE_DIR} not found — run from the repository root.")
        return None

    hooks_dir = effective_hooks_dir()
    hooks_dir.mkdir(parents=True, exist_ok=True)

    installed = []
    for source in sorted(SOURCE_DIR.iterdir()):
        if source.name.startswith(".") or source.suffix == ".md":
            continue
        if source.name in exclude:
            continue
        destination = hooks_dir / source.name
        # Only rewrite on real content drift so self-sync stays cheap and
        # never churns mtimes of hooks that are already current.
        if destination.exists() and filecmp.cmp(source, destination, shallow=False):
            continue
        shutil.copy2(source, destination)
        # Git runs hooks only when they are executable.
        destination.chmod(destination.stat().st_mode
                          | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        installed.append(destination)
    return installed


def main() -> int:
    parser = argparse.ArgumentParser(description="Install .githooks/* into the active Git hooks directory.")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="NAME",
        help="skip this hook file (e.g. the hook currently being executed)",
    )
    args = parser.parse_args()

    installed = install_hooks(exclude=args.exclude)
    if installed is None:
        return 1

    if not installed:
        print("All Git hooks are already up to date.")
        return 0

    hooks_dir = effective_hooks_dir()
    print(f"Installed {len(installed)} Git hook(s) into {hooks_dir}:")
    for dest in installed:
        print(f"  - {dest}")
    print("Hooks are now active for the next commit.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
