"""
Comprehensive pytest suite for the SOC git hooks.

Every test drives a **throwaway repository** — the ``hook_sandbox`` fixture in
``tests/conftest.py`` — with the real ``.githooks/*`` scripts installed into
it. The suite is therefore free to create branches, commit, merge and push;
``real_checkout_guard`` re-checks the developer's checkout after each test and
fails it if the real HEAD moved, a tracked file was reverted or rewritten, a
file vanished, or the real commit-audit log grew.

(That guard exists because an earlier version of this file ran git *here*:
``git checkout main --force`` after switching to a throwaway branch, plus
``git reset HEAD~1``, which discarded a developer's uncommitted work.)

Hooks under test:
  1. pre-commit         -- syntax checks, secret scan, hook self-sync
  2. commit-msg         -- Conventional Commits validation (+ env overrides)
  3. prepare-commit-msg -- type/scope pre-fill from the branch name
  4. post-commit        -- commit audit trail
  5. post-merge         -- hook re-install after a pull/merge
  6. pre-push           -- full test-suite gate before a push

The exhaustive message-level matrices live in tests/test_commit_msg_hook.py
(configurable rule-set) and tests/test_commit_conventions.py (default policy);
this file covers integration, overrides and the remaining hooks.

NOTE: hook scripts spawn a dozen shell processes each, so on Windows (where
``sh`` costs ~75 ms) a single hook run takes seconds. The suite builds one
sandbox per session and copies it per test, and only the tests that need a
real ``git commit`` pay for one.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOKS = ROOT / ".githooks"
CONFIG = ROOT / "commitlint.config.json"

pytestmark = pytest.mark.usefixtures("real_checkout_guard")

#: The hook's built-in policy (see .githooks/commit-msg): scopes forbidden,
#: and only these types allowed unless SOC_COMMIT_TYPES widens it.
DEFAULT_TYPES = ["feat", "fix", "docs", "test"]
ALL_HOOKS = ("pre-commit", "commit-msg", "prepare-commit-msg",
             "post-commit", "post-merge", "pre-push")


def configured_types() -> list[str]:
    """The shared rule-set commitlint.config.json advertises."""
    return json.loads(CONFIG.read_text(encoding="utf-8"))["types"]


def env_with(**overrides) -> dict:
    env = os.environ.copy()
    env.update(overrides)
    return env


def pytest_available() -> bool:
    """pre-push shells out to bare ``python -m pytest``; skip if it is absent."""
    probe = subprocess.run(
        [sys.executable, "-m", "pytest", "--version"],
        capture_output=True, text=True, timeout=60,
    )
    return probe.returncode == 0


def real_head() -> str:
    """Read the real checkout's HEAD — read-only, never a mutation."""
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(ROOT),
        capture_output=True, text=True, timeout=60,
    ).stdout.strip()


# ================================================================
#  The hook sources themselves (read-only)
# ================================================================


class TestHookSources:
    """The versioned hook scripts the installer ships."""

    @pytest.mark.parametrize("name", ALL_HOOKS)
    def test_hook_exists_and_is_not_empty(self, name):
        hook = HOOKS / name
        assert hook.is_file(), f".githooks/{name} missing"
        assert hook.stat().st_size > 0, f".githooks/{name} is empty"

    @pytest.mark.parametrize("name", ALL_HOOKS)
    def test_hook_is_a_posix_script_with_lf_endings(self, name):
        raw = (HOOKS / name).read_bytes()
        assert raw.startswith(b"#!/bin/sh"), f"{name} needs a #!/bin/sh shebang"
        assert b"\r\n" not in raw, (
            f"{name} has CRLF line endings — CR becomes part of the command "
            "when the hook runs on Linux CI"
        )

    @pytest.mark.skipif(os.name == "nt", reason="chmod is advisory on Windows")
    def test_hooks_are_executable(self):
        for name in ALL_HOOKS:
            mode = (HOOKS / name).stat().st_mode
            assert mode & stat.S_IXUSR, f"{name} is not executable"


# ================================================================
#  Isolation — the reason this suite was rewritten
# ================================================================


class TestSandboxIsolation:
    """The suite must never mutate the developer's checkout."""

    def test_sandbox_is_a_separate_repository(self, hook_sandbox):
        top = hook_sandbox.git("rev-parse", "--show-toplevel").stdout.strip()
        assert Path(top).resolve() == hook_sandbox.root.resolve()
        assert hook_sandbox.root.resolve() != ROOT.resolve()
        assert hook_sandbox.git("rev-parse", "HEAD").stdout.strip() != real_head()

    def test_branches_created_in_the_sandbox_do_not_exist_here(self, hook_sandbox):
        hook_sandbox.new_branch("feat/only-in-the-sandbox")
        assert hook_sandbox.current_branch() == "feat/only-in-the-sandbox"

        real_branches = subprocess.run(
            ["git", "branch", "--list", "--format=%(refname:short)"], cwd=str(ROOT),
            capture_output=True, text=True, timeout=60,
        ).stdout.split()
        assert "feat/only-in-the-sandbox" not in real_branches, (
            "a sandbox branch leaked into the real checkout"
        )

    def test_a_sandbox_commit_moves_nothing_here_and_audits_the_sandbox(self, hook_sandbox):
        before_head = real_head()
        real_log = ROOT / "data" / "audit" / "commits.log"
        before_size = real_log.stat().st_size if real_log.exists() else None

        hook_sandbox.commit_file("feat: sandbox-only commit", "note.txt", "hi\n")

        assert real_head() == before_head, "the real HEAD moved"
        assert hook_sandbox.audit_log.exists(), "post-commit audited nothing"
        assert "feat: sandbox-only commit" in hook_sandbox.audit_log.read_text(encoding="utf-8")
        after_size = real_log.stat().st_size if real_log.exists() else None
        assert after_size == before_size, "the real audit log was appended to"

    def test_installed_hooks_come_from_the_sandbox_copy(self, hook_sandbox):
        installed = hook_sandbox.root / ".git" / "hooks" / "commit-msg"
        assert installed.read_bytes() == (HOOKS / "commit-msg").read_bytes()

    def test_the_guard_itself_can_fail(self, monkeypatch):
        """A guard that cannot fail is not a guard."""
        try:
            import conftest as conftest_mod
        except ImportError:  # imported as a package when tests/ has an __init__.py
            import tests.conftest as conftest_mod

        before = conftest_mod.real_checkout_state()
        states = iter([before, dict(before, head="0" * 40)])
        monkeypatch.setattr(conftest_mod, "real_checkout_state", lambda: dict(next(states)))

        guard = conftest_mod.real_checkout_guard.__wrapped__()
        next(guard)
        with pytest.raises(AssertionError, match="HEAD moved"):
            next(guard)


# ================================================================
#  1. pre-commit
# ================================================================


class TestPreCommitHook:
    """Tests for .githooks/pre-commit"""

    def test_hook_exists(self):
        assert (HOOKS / "pre-commit").exists()

    def test_runs_and_reports_the_banner(self, hook_sandbox):
        result = hook_sandbox.run_hook("pre-commit")
        assert result.returncode in (0, 1)
        assert "Pre-Commit" in result.stdout

    def test_blocks_a_hardcoded_weak_password(self, hook_sandbox):
        """The gate end-to-end: staged secret -> the commit does not happen."""
        hook_sandbox.write("config.py", 'password = "admin123"\n')
        before = hook_sandbox.commit_count()

        result = hook_sandbox.commit("feat: add config", "config.py")

        combined = result.stdout + result.stderr
        assert result.returncode != 0
        assert "SECURITY" in combined
        assert "config.py" in combined, "the report must name the offending file"
        assert hook_sandbox.commit_count() == before, "the bad commit went through"

    def test_allows_a_clean_commit(self, hook_sandbox):
        hook_sandbox.write("clean.py", "import os\nADMIN_PASSWORD = os.environ['ADMIN_PASSWORD']\n")
        result = hook_sandbox.commit("feat: add clean module", "clean.py")
        assert result.returncode == 0, result.stdout + result.stderr
        assert hook_sandbox.head_subject() == "feat: add clean module"

    def test_no_verify_bypasses_the_scan(self, hook_sandbox):
        hook_sandbox.write("bypassed.py", 'password = "admin123"\n')
        result = hook_sandbox.commit("feat: bypass the scan", "bypassed.py", extra=["--no-verify"])
        assert result.returncode == 0
        assert hook_sandbox.head_subject() == "feat: bypass the scan"

    def test_blocks_invalid_python_syntax(self, hook_sandbox):
        hook_sandbox.write("broken.py", "def nope(:\n    pass\n")
        hook_sandbox.stage("broken.py")
        result = hook_sandbox.run_hook("pre-commit")
        assert "SYNTAX ERROR" in result.stdout and "broken.py" in result.stdout

    def test_blocks_invalid_javascript_syntax(self, hook_sandbox):
        hook_sandbox.write("broken.js", "function foo() { if (true) {\n")
        hook_sandbox.stage("broken.js")
        result = hook_sandbox.run_hook("pre-commit")
        assert "SYNTAX ERROR" in result.stdout

    def test_admin_password_without_an_env_fallback_is_blocked(self, hook_sandbox):
        hook_sandbox.write("settings.py", 'ADMIN_PASSWORD = "sup3rsecret"\n')
        hook_sandbox.stage("settings.py")
        result = hook_sandbox.run_hook("pre-commit")
        assert "Hardcoded admin password" in result.stdout + result.stderr

    def test_env_files_are_exempt_from_the_secret_scan(self, hook_sandbox):
        hook_sandbox.write("local.env", 'password="admin123"\n')
        hook_sandbox.stage("local.env")
        result = hook_sandbox.run_hook("pre-commit")
        assert result.returncode == 0, result.stdout + result.stderr

    def test_self_sync_runs(self, hook_sandbox):
        hook_sandbox.write("note.txt", "x\n")
        hook_sandbox.stage("note.txt")
        result = hook_sandbox.run_hook("pre-commit")
        combined = result.stdout + result.stderr
        assert result.returncode == 0, combined
        assert "hook" in combined.lower(), "self-sync printed nothing"

    def test_a_broken_self_sync_is_a_warning_not_a_blocker(self, hook_sandbox):
        """The self-sync is a convenience; it must not gate committing."""
        hook_sandbox.remove_installer()
        hook_sandbox.write("note.txt", "x\n")
        hook_sandbox.stage("note.txt")
        result = hook_sandbox.run_hook("pre-commit")
        combined = result.stdout + result.stderr
        assert "WARNING" in combined, combined
        assert "ALL CHECKS PASSED" in combined, "a broken self-sync blocked the commit"


# ================================================================
#  2. commit-msg
# ================================================================


class TestCommitMsgHook:
    """Tests for .githooks/commit-msg (integration + overrides)."""

    def test_hook_exists(self):
        assert (HOOKS / "commit-msg").exists()

    def test_accepts_a_conventional_subject(self, hook_sandbox):
        result = hook_sandbox.commit_file("feat: do the thing", "note.txt", "x\n")
        assert result.returncode == 0, result.stderr
        assert hook_sandbox.head_subject() == "feat: do the thing"

    def test_rejects_a_non_conventional_subject(self, hook_sandbox):
        before = hook_sandbox.commit_count()
        result = hook_sandbox.commit_file("updated the thing", "note.txt", "x\n")
        assert result.returncode != 0
        assert "Conventional Commits" in result.stderr
        assert "Found:" in result.stderr and "Expected:" in result.stderr
        assert hook_sandbox.commit_count() == before

    def test_rejects_an_unknown_type(self, hook_sandbox):
        message = hook_sandbox.write_message_file("chore: tidy up\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 1
        assert "Unknown commit type" in result.stderr

    def test_rejects_a_scope_by_default(self, hook_sandbox):
        message = hook_sandbox.write_message_file("feat(api): add endpoint\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 1
        assert "Scopes are forbidden" in result.stderr

    def test_honours_the_configured_rule_set(self, hook_sandbox, monkeypatch):
        """commitlint.config.json's wider types + scopes, via the env overrides."""
        monkeypatch.setenv("SOC_COMMIT_TYPES", " ".join(configured_types()))
        monkeypatch.setenv("SOC_SCOPE_USAGE", "optional")
        message = hook_sandbox.write_message_file("refactor(api)!: reshape the handler\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 0, result.stderr

    def test_rejects_emoji_in_the_subject(self, hook_sandbox):
        message = hook_sandbox.write_message_file("feat: rocket \U0001f680 launch\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 1
        assert "emoji" in result.stderr.lower()

    def test_allows_emoji_in_the_body(self, hook_sandbox):
        message = hook_sandbox.write_message_file(
            "feat: add the feature\n\nShipped \u2705\n"
        )
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 0, result.stderr

    def test_rejects_an_over_long_subject(self, hook_sandbox):
        message = hook_sandbox.write_message_file("feat: " + "a" * 200 + "\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 1
        assert "chars (max" in result.stderr

    def test_a_shorter_maximum_is_honoured(self, hook_sandbox):
        message = hook_sandbox.write_message_file("feat: far too long\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)], env={"SOC_COMMIT_HEADER_MAX": "10"})
        assert result.returncode == 1

    def test_the_bypass_environment_variable_works(self, hook_sandbox):
        message = hook_sandbox.write_message_file("not a conventional subject\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)], env={"SOC_SKIP_COMMIT_MSG_CHECK": "1"})
        assert result.returncode == 0, result.stderr

    def test_a_valid_subject_reports_success(self, hook_sandbox):
        message = hook_sandbox.write_message_file("feat: something\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 0
        assert "Conventional commit subject" in result.stdout

    @pytest.mark.parametrize("exempt", [
        "Merge branch 'feat/login' into main",
        'Revert "feat: add login"',
    ])
    def test_exempt_subjects_pass(self, hook_sandbox, exempt):
        message = hook_sandbox.write_message_file(exempt + "\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 0, result.stderr

    def test_a_long_body_line_only_warns(self, hook_sandbox):
        message = hook_sandbox.write_message_file("feat: short subject\n\n" + "x" * 120 + "\n")
        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 0, result.stderr
        assert "recommended max 72" in result.stderr


# ================================================================
#  3. prepare-commit-msg
# ================================================================


def sb_comments() -> str:
    """Git's default commit-template scaffolding (comment lines only)."""
    return ("# Please enter the commit message for your changes.\n"
            "# Lines starting with '#' are ignored.\n")


class TestPrepareCommitMsgHook:
    """Tests for .githooks/prepare-commit-msg"""

    def test_hook_exists(self):
        assert (HOOKS / "prepare-commit-msg").exists()

    def test_runs_without_crashing_on_an_empty_file(self, hook_sandbox):
        message = hook_sandbox.write_message_file("")
        result = hook_sandbox.run_hook("prepare-commit-msg", [str(message), "message"])
        assert result.returncode == 0

    def test_skips_a_non_message_source(self, hook_sandbox):
        message = hook_sandbox.write_message_file("")
        result = hook_sandbox.run_hook("prepare-commit-msg", [str(message), "template"])
        assert result.returncode == 0
        assert message.read_text(encoding="utf-8") == ""

    def test_skips_a_file_that_already_has_content(self, hook_sandbox):
        message = hook_sandbox.write_message_file("my custom message\n")
        result = hook_sandbox.run_hook("prepare-commit-msg", [str(message), "message"])
        assert result.returncode == 0
        assert "my custom message" in message.read_text(encoding="utf-8")

    def test_skips_a_file_with_only_comment_scaffolding(self, hook_sandbox):
        message = hook_sandbox.write_message_file(sb_comments())
        result = hook_sandbox.run_hook("prepare-commit-msg", [str(message), "message"])
        assert result.returncode == 0
        assert message.read_text(encoding="utf-8").startswith("feat: ")

    def test_respects_the_per_repo_opt_out(self, hook_sandbox):
        hook_sandbox.git("config", "soc.prepareCommitMsg.disable", "true")
        message = hook_sandbox.write_message_file("")
        result = hook_sandbox.run_hook("prepare-commit-msg", [str(message), "message"])
        assert result.returncode == 0
        assert message.read_text(encoding="utf-8") == ""

    def test_opt_out_can_be_cleared_again(self, hook_sandbox):
        hook_sandbox.git("config", "soc.prepareCommitMsg.disable", "true")
        hook_sandbox.git("config", "--unset", "soc.prepareCommitMsg.disable")
        message = hook_sandbox.write_message_file("")
        hook_sandbox.run_hook("prepare-commit-msg", [str(message), "message"])
        assert message.read_text(encoding="utf-8").startswith("feat: ")

    def test_a_prefilled_message_survives_the_validator(self, hook_sandbox):
        """The pre-fill plus a subject must pass the hook that runs right after it.

        The editor is where the analyst types the subject, so the two hooks are
        chained here exactly the way Git chains them: pre-fill, then a subject,
        then commit-msg.
        """
        hook_sandbox.new_branch("issue-7-login-fails")
        message = hook_sandbox.write_message_file(sb_comments())
        hook_sandbox.run_hook("prepare-commit-msg", [str(message), "message"])

        text = message.read_text(encoding="utf-8")
        assert text.startswith("fix: "), text.splitlines()[:1]
        message.write_text(text.replace("fix: \n", "fix: guard the login form\n"), encoding="utf-8")

        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 0, result.stderr

    @pytest.mark.xfail(
        strict=False,
        reason=(
            "Known mismatch: prepare-commit-msg pre-fills a scope (feat/palette -> "
            "'feat(palette): ') while commit-msg rejects every scope by default "
            "(commitlint.config.json scopeUsage=forbidden), so a scoped pre-fill "
            "never passes the validator that follows it"
        ),
    )
    def test_a_scoped_prefill_survives_the_validator(self, hook_sandbox):
        """A pre-fill should always survive the validator that runs right after it."""
        hook_sandbox.new_branch("feat/palette")
        message = hook_sandbox.write_message_file(sb_comments())
        hook_sandbox.run_hook("prepare-commit-msg", [str(message), "message"])

        text = message.read_text(encoding="utf-8")
        assert text.startswith("feat(palette): "), text.splitlines()[:1]
        message.write_text(
            text.replace("feat(palette): \n", "feat(palette): add the palette\n"),
            encoding="utf-8",
        )

        result = hook_sandbox.run_hook("commit-msg", [str(message)])
        assert result.returncode == 0, result.stderr


class TestPrepareCommitMsgScope:
    """The type (and scope) inferred from the branch name."""

    @staticmethod
    def _prefill(sandbox, branch: str) -> str:
        sandbox.new_branch(branch)
        message = sandbox.write_message_file(sb_comments())
        result = sandbox.run_hook("prepare-commit-msg", [str(message), "message"])
        assert result.returncode == 0, result.stderr
        return message.read_text(encoding="utf-8").splitlines()[0]

    @pytest.mark.parametrize("branch,expected", [
        ("feat/api-ratelimits", "feat(api): "),
        ("feat/dashboard-alerts", "feat(dashboard): "),
        ("fix/network-packets", "fix(network): "),
        ("feat-api-ratelimits", "feat(api): "),
        ("feat_123-desc", "feat(desc): "),
        ("hotfix/db-connection", "fix(db): "),
        ("issue-42-fix-login", "fix: "),
        ("feat", "feat: "),
        ("my-feature-branch", "feat: "),
    ])
    def test_branch_name_prefill(self, hook_sandbox, branch, expected):
        assert self._prefill(hook_sandbox, branch) == expected

    def test_the_branch_stays_inside_the_sandbox(self, hook_sandbox):
        self._prefill(hook_sandbox, "feat/isolated")
        assert hook_sandbox.current_branch() == "feat/isolated"
        top = hook_sandbox.git("rev-parse", "--show-toplevel").stdout.strip()
        assert Path(top).resolve() == hook_sandbox.root.resolve()


# ================================================================
#  4. post-commit
# ================================================================


class TestPostCommitHook:
    """Tests for .githooks/post-commit"""

    def test_hook_exists(self):
        assert (HOOKS / "post-commit").exists()

    def test_hook_always_exits_zero(self, hook_sandbox):
        assert hook_sandbox.run_hook("post-commit").returncode == 0

    def test_creates_an_audit_log_entry(self, hook_sandbox):
        hook_sandbox.commit_file("feat: audit me", "note.txt", "x\n")
        lines = hook_sandbox.audit_log.read_text(encoding="utf-8").splitlines()
        assert lines and "feat: audit me" in lines[-1]

    def test_audit_line_format(self, hook_sandbox):
        hook_sandbox.commit_file("feat: check the format", "note.txt", "x\n")
        last = hook_sandbox.audit_log.read_text(encoding="utf-8").splitlines()[-1]
        pattern = (
            r"^\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\]]*\] "
            r"Hook Sandbox <hooks@sandbox\.test> \([0-9a-f]+\) "
            r"feat: check the format$"
        )
        assert re.match(pattern, last), f"unexpected audit line: {last!r}"

    def test_audit_log_override_relative_to_the_repo_root(self, hook_sandbox):
        hook_sandbox.write("note.txt", "x\n")
        hook_sandbox.stage("note.txt")
        result = hook_sandbox.git(
            "commit", "-m", "feat: custom audit path",
            env=env_with(SOC_COMMIT_AUDIT_LOG="logs/relative.log"),
        )
        assert result.returncode == 0, result.stderr
        assert (hook_sandbox.root / "logs" / "relative.log").exists()

    def test_audit_log_override_absolute(self, hook_sandbox, tmp_path):
        target = tmp_path / "elsewhere" / "audit.log"
        hook_sandbox.write("note.txt", "x\n")
        hook_sandbox.stage("note.txt")
        result = hook_sandbox.git(
            "commit", "-m", "feat: absolute audit path",
            env=env_with(SOC_COMMIT_AUDIT_LOG=str(target)),
        )
        assert result.returncode == 0, result.stderr
        assert target.exists()

    def test_never_blocks_a_commit(self, hook_sandbox):
        """A logging failure must not cost the developer their commit."""
        result = hook_sandbox.run_hook(
            "post-commit", env={"SOC_COMMIT_AUDIT_LOG": str(hook_sandbox.root)}  # a directory
        )
        assert result.returncode == 0

    def test_ignores_an_unwritable_log_path(self, hook_sandbox):
        assert hook_sandbox.run_hook("post-commit").returncode == 0
        assert hook_sandbox.run_hook(
            "post-commit", env={"SOC_COMMIT_AUDIT_LOG": "/nonexistent/audit.log"}
        ).returncode == 0


# ================================================================
#  5. post-merge
# ================================================================


class TestPostMergeHook:
    """Tests for .githooks/post-merge"""

    def test_hook_exists(self):
        assert (HOOKS / "post-merge").exists()

    def test_merge_completes_and_reinstalls_a_deleted_hook(self, hook_sandbox):
        """post-merge re-runs the installer, so hooks survive a pull."""
        hook_sandbox.new_branch("feat/branch-work")
        hook_sandbox.commit_file("feat: branch work", "branch.txt", "b\n")
        hook_sandbox.checkout("main")

        removed = hook_sandbox.root / ".git" / "hooks" / "post-commit"
        removed.unlink()
        assert not removed.exists()

        result = hook_sandbox.git(
            "merge", "--no-ff", "-m", "Merge branch 'feat/branch-work'", "feat/branch-work"
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert removed.exists(), "post-merge did not re-install the hooks"


# ================================================================
#  6. pre-push (local bare remote; real test-suite run)
# ================================================================


@pytest.mark.skipif(not pytest_available(), reason="needs python -m pytest")
class TestPrePushHook:
    """Tests for .githooks/pre-push"""

    def test_hook_exists(self):
        assert (HOOKS / "pre-push").exists()

    def test_blocks_a_push_when_the_tests_fail(self, hook_sandbox):
        hook_sandbox.add_bare_remote()
        hook_sandbox.write("tests/test_fail.py", "def test_fail():\n    assert False\n")
        hook_sandbox.stage("tests/test_fail.py")
        hook_sandbox.git("commit", "-q", "--no-verify", "-m", "feat: failing test", check=True)

        result = hook_sandbox.git("push", "origin", "main")
        combined = result.stdout + result.stderr
        assert result.returncode != 0
        assert "PUSH BLOCKED" in combined or "Tests failed" in combined

    def test_allows_a_push_when_everything_passes(self, hook_sandbox):
        hook_sandbox.add_bare_remote()
        hook_sandbox.write("tests/test_ok.py", "def test_ok():\n    assert True\n")
        # pre-push also runs scripts/check_openapi.py; provide a passing stub.
        hook_sandbox.write("scripts/check_openapi.py", "raise SystemExit(0)\n")
        hook_sandbox.stage("tests/test_ok.py", "scripts/check_openapi.py")
        hook_sandbox.git("commit", "-q", "--no-verify", "-m", "feat: passing test", check=True)

        result = hook_sandbox.git("push", "origin", "main")
        assert result.returncode == 0, result.stdout + result.stderr


# ================================================================
#  7. scripts/install_git_hooks.py
# ================================================================


class TestInstallScript:
    """Tests for scripts/install_git_hooks.py"""

    def test_script_exists(self):
        assert (ROOT / "scripts" / "install_git_hooks.py").exists()

    def test_help_runs(self):
        result = subprocess.run(
            ["python", "scripts/install_git_hooks.py", "--help"],
            capture_output=True, text=True, timeout=60, cwd=str(ROOT),
        )
        assert result.returncode == 0
        assert "hook" in result.stdout.lower()

    def test_syncs_the_sandbox_and_is_idempotent(self, hook_sandbox):
        (hook_sandbox.root / ".git" / "hooks" / "commit-msg").unlink()

        first = subprocess.run(
            ["python", "scripts/install_git_hooks.py"],
            capture_output=True, text=True, timeout=120, cwd=str(hook_sandbox.root),
        )
        assert first.returncode == 0, first.stdout + first.stderr
        assert (hook_sandbox.root / ".git" / "hooks" / "commit-msg").exists()

        second = subprocess.run(
            ["python", "scripts/install_git_hooks.py"],
            capture_output=True, text=True, timeout=120, cwd=str(hook_sandbox.root),
        )
        assert second.returncode == 0
        assert "already up to date" in second.stdout
