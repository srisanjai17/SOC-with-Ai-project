"""Pytest configuration - adds project root to sys.path.

Also hosts the throwaway-git-repo helpers used by the Git-hook suites.

Why they exist: those tests used to drive git *in this checkout*. They
created and deleted branches here, committed a probe, ran `git reset
HEAD~1`, and — the destructive one — `git checkout main --force`, which
threw away every uncommitted change in the developer's working tree.
Everything now runs in a sandbox repo under pytest's ``tmp_path``, and
``real_checkout_guard`` re-checks the real checkout after every hook test
so a regression fails loudly instead of quietly eating someone's work.
"""
import os
import shutil
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

# Add project root to sys.path so 'src' package is importable
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

REAL_ROOT = Path(project_root)
GITHOOKS_DIR = REAL_ROOT / ".githooks"
COMMIT_AUDIT_LOG = REAL_ROOT / "data" / "audit" / "commits.log"

HOOK_NAMES = (
    "pre-commit",
    "commit-msg",
    "prepare-commit-msg",
    "post-commit",
    "post-merge",
    "pre-push",
)


def git_in(repo: Path, *args: str, check: bool = False, env: dict | None = None):
    """Run git in *repo*. Never call this with the real checkout from a test."""
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=120,
        check=check,
        env=env,
    )


def _audit_log_fingerprint() -> tuple:
    if not COMMIT_AUDIT_LOG.exists():
        return (False, None, None)
    st = COMMIT_AUDIT_LOG.stat()
    return (True, st.st_size, st.st_mtime_ns)


def real_checkout_state() -> dict:
    """Fingerprint the parts of the real checkout a hook test could damage."""
    return {
        "head": git_in(REAL_ROOT, "rev-parse", "HEAD").stdout.strip(),
        # Tracked-file modifications only, so concurrent edits elsewhere in
        # the tree (other agents, an editor) do not trip the guard.
        "tracked": git_in(
            REAL_ROOT, "status", "--porcelain=v1", "--untracked-files=no"
        ).stdout,
        "untracked": set(
            git_in(REAL_ROOT, "ls-files", "--others", "--exclude-standard")
            .stdout.splitlines()
        ),
        "hooks_path": git_in(REAL_ROOT, "config", "--get", "core.hooksPath").stdout.strip(),
        "audit": _audit_log_fingerprint(),
    }


@pytest.fixture
def real_checkout_guard():
    """Fail the test if it damaged the developer's real checkout.

    Detects the four ways the old suites (and the incident they caused) could
    mutate this repo: a moved HEAD, reverted/rewritten tracked files, deleted
    files, a changed core.hooksPath, or an appended commit-audit log.
    """
    before = real_checkout_state()
    yield
    after = real_checkout_state()

    assert after["head"] == before["head"], (
        "the real checkout's HEAD moved during a hook test "
        f"({before['head'][:12]} -> {after['head'][:12]}); hook tests must never "
        "run git in the developer's working tree"
    )
    assert after["tracked"] == before["tracked"], (
        "tracked files in the real checkout changed during a hook test "
        "(a checkout/reset would revert a developer's uncommitted work)"
    )
    vanished = sorted(before["untracked"] - after["untracked"])
    assert not vanished, (
        "files vanished from the real checkout during a hook test: "
        f"{vanished[:10]}"
    )
    assert after["hooks_path"] == before["hooks_path"], (
        "core.hooksPath in the real checkout changed during a hook test"
    )
    assert after["audit"] == before["audit"], (
        "the real commit-audit log was written during a hook test; hooks must "
        "only ever audit the sandbox repo"
    )


class HookSandbox:
    """A throwaway git repository that runs the real ``.githooks/*`` hooks.

    The repository mirrors the layout the hooks expect (``.githooks/``,
    ``commitlint.config.json``, ``scripts/install_git_hooks.py``) so the
    hook scripts — including their self-sync and audit-log paths — behave
    exactly as they do in the real checkout, while every git command they
    run lands in ``tmp_path``.
    """

    def __init__(self, root: Path):
        self.root = Path(root) / "repo"
        self.hooks = self.root / ".githooks"

    # -- construction -----------------------------------------------------

    @classmethod
    def clone(cls, template: "HookSandbox", destination: Path) -> "HookSandbox":
        """Copy a pre-built sandbox so each test starts from the same state.

        Building one (git init + hook install + seed commit) costs a few
        seconds of process spawning, so the suite builds it once per session
        and copies it per test.
        """
        sandbox = cls(destination)
        shutil.copytree(template.root, sandbox.root)
        return sandbox

    def create(self, *, with_installer: bool = True, seed: bool = True) -> "HookSandbox":
        """Build the sandbox: copy the hooks in, git init, install, seed."""
        self.root.mkdir(parents=True, exist_ok=True)
        shutil.copytree(GITHOOKS_DIR, self.hooks)

        config = REAL_ROOT / "commitlint.config.json"
        if config.exists():
            shutil.copy2(config, self.root / config.name)

        if with_installer:
            installer = REAL_ROOT / "scripts" / "install_git_hooks.py"
            if installer.exists():
                (self.root / "scripts").mkdir(exist_ok=True)
                shutil.copy2(installer, self.root / "scripts" / installer.name)

        self.git("init", "-q", "-b", "main", check=True)
        self.git("config", "user.name", "Hook Sandbox", check=True)
        self.git("config", "user.email", "hooks@sandbox.test", check=True)
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.autocrlf", "false")
        self.install_hooks()

        if seed:
            self.write("README.md", "sandbox\n")
            self.git("add", "-A", check=True)
            # --no-verify: the seed is scaffolding, not something under test.
            self.git("commit", "-q", "--no-verify", "-m", "feat: seed sandbox", check=True)
        return self

    def install_hooks(self, exclude=()) -> None:
        """Copy .githooks/* into the sandbox's .git/hooks (the real install path)."""
        dest_dir = self.root / ".git" / "hooks"
        dest_dir.mkdir(parents=True, exist_ok=True)
        for src in sorted(self.hooks.iterdir()):
            if src.name in exclude or src.name.startswith("."):
                continue
            dest = dest_dir / src.name
            shutil.copy2(src, dest)
            dest.chmod(
                dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
            )

    def remove_installer(self) -> None:
        """Delete the self-sync installer so its failure path can be tested."""
        installer = self.root / "scripts" / "install_git_hooks.py"
        if installer.exists():
            installer.unlink()

    # -- running things ---------------------------------------------------

    def git(self, *args: str, check: bool = False, env: dict | None = None):
        return git_in(self.root, *args, check=check, env=env)

    def run_hook(self, name: str, args=None, env: dict | None = None):
        """Invoke a hook directly, from inside the sandbox."""
        run_env = os.environ.copy()
        if env:
            run_env.update(env)
        return subprocess.run(
            ["sh", str(self.hooks / name), *(args or [])],
            cwd=str(self.root),
            capture_output=True,
            text=True,
            timeout=180,
            env=run_env,
        )

    # -- repository fixtures ---------------------------------------------

    def write(self, rel_path: str, content: str) -> Path:
        path = self.root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content), encoding="utf-8")
        return path

    def stage(self, *rel_paths: str):
        return self.git("add", "--", *rel_paths)

    def commit(self, message: str, *rel_paths: str, extra=(), env=None):
        """Stage *rel_paths* and commit, letting the installed hooks run."""
        if rel_paths:
            self.stage(*rel_paths)
        cmd = ["commit", "-m", message, *extra]
        return self.git(*cmd, env=env)

    def commit_file(self, message: str, rel_path: str, content: str, **kw):
        self.write(rel_path, content)
        return self.commit(message, rel_path, **kw)

    def write_message_file(self, message: str, name: str = "MSG") -> Path:
        path = self.root / name
        path.write_text(message, encoding="utf-8")
        return path

    def head_subject(self) -> str:
        return self.git("log", "-1", "--format=%s").stdout.strip()

    def commit_count(self) -> int:
        return int(self.git("rev-list", "--count", "HEAD").stdout.strip() or 0)

    def current_branch(self) -> str:
        return self.git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()

    def new_branch(self, name: str):
        return self.git("checkout", "-q", "-b", name, check=True)

    def checkout(self, name: str):
        return self.git("checkout", "-q", name, check=True)

    @property
    def audit_log(self) -> Path:
        return self.root / "data" / "audit" / "commits.log"

    def add_bare_remote(self, name: str = "origin") -> Path:
        bare = self.root.parent / f"{name}.git"
        subprocess.run(
            ["git", "init", "-q", "--bare", str(bare)],
            capture_output=True, text=True, check=True, timeout=60,
        )
        self.git("remote", "add", name, str(bare), check=True)
        return bare


@pytest.fixture(scope="session")
def _sandbox_template(tmp_path_factory) -> HookSandbox:
    """One fully-built sandbox for the whole session, copied per test."""
    if shutil.which("git") is None:
        pytest.skip("git is not available")
    return HookSandbox(tmp_path_factory.mktemp("hook-sandbox-template")).create()


@pytest.fixture
def hook_sandbox(_sandbox_template, tmp_path) -> HookSandbox:
    """A throwaway repo with the real hooks installed. Safe to mutate."""
    return HookSandbox.clone(_sandbox_template, tmp_path)
