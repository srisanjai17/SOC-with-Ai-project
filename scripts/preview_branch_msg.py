#!/usr/bin/env python3
"""
Create a feature branch and preview the auto-generated commit message.

Usage:
    python scripts/preview_branch_msg.py feat/my-feature
    python scripts/preview_branch_msg.py fix/db-connection
    python scripts/preview_branch_msg.py feat_123-api-v2

Shows what the prepare-commit-msg hook will pre-fill when you run
`git commit` on the new branch.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / ".githooks" / "prepare-commit-msg"


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10, **kw)


def main() -> int:
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <branch-name>")
        print(f"  e.g. {sys.argv[0]} feat/my-feature")
        return 1

    branch = sys.argv[1]

    # Sanity-check the branch name
    if " " in branch or ".." in branch or branch.startswith("-"):
        print(f"Error: '{branch}' is not a valid branch name", file=sys.stderr)
        return 1

    # Check current state
    head = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(ROOT))
    if head.returncode != 0:
        print("Error: not inside a git repository", file=sys.stderr)
        return 1
    original_branch = head.stdout.strip()

    # Check the branch doesn't already exist
    check = run(["git", "rev-parse", "--verify", branch], cwd=str(ROOT))
    if check.returncode == 0:
        print(f"Branch '{branch}' already exists.")
        print(f"  Delete it first: git branch -D {branch}")
        return 1

    # Create the branch
    created = run(["git", "checkout", "-b", branch], cwd=str(ROOT))
    if created.returncode != 0:
        print(f"Error creating branch: {created.stderr.strip()}", file=sys.stderr)
        return 1

    try:
        # Write an empty temp file and run the hook
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".msg", dir=str(ROOT), delete=False, encoding="utf-8"
        ) as f:
            f.write("")
            msg_path = f.name

        hook_result = run(
            ["sh", str(HOOK), msg_path, "message"],
            cwd=str(ROOT),
        )

        # Read the result
        content = Path(msg_path).read_text(encoding="utf-8").strip()

        # Clean up temp file
        Path(msg_path).unlink(missing_ok=True)

        # Print the preview
        print(f"Branch:   {branch}")
        print(f"Message:  {content}")
        print()

        if content:
            # Show what a full commit would look like
            print("Preview:")
            print("  " + content)
            print("  ")
            print("  Your commit message here.")
            print()

        # Show how to commit
        print("To commit on this branch:")
        print(f"  git commit -m \"{content}Your message here\"")
        print()
        print(f"To discard: git checkout {original_branch} && git branch -D {branch}")
        return 0

    finally:
        # Always go back to the original branch
        run(["git", "checkout", original_branch, "--force"], cwd=str(ROOT))
        run(["git", "branch", "-D", branch], cwd=str(ROOT))


if __name__ == "__main__":
    raise SystemExit(main())
