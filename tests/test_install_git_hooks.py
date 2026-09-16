"""
Unit tests for scripts/install_git_hooks.py.

Covers:
  - effective_hooks_dir(): core.hooksPath resolution, fallback to .git/hooks
  - install_hooks():       exclude list, drift detection, idempotency,
                           executable bits, hidden files / .md skipped
  - main():                argument parsing, output messages, error paths
"""
from __future__ import annotations

import filecmp
import os
import stat
import subprocess
import textwrap
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Import the module under test
import importlib
import sys

ROOT = Path(__file__).resolve().parent.parent

# This suite is already hermetic (tmp_path + patched module globals). The guard
# keeps it that way: it fails the test if anything ever starts touching the
# real checkout again.
pytestmark = pytest.mark.usefixtures("real_checkout_guard")


def _import():
    """Import install_git_hooks fresh each time so patches land cleanly."""
    mod_name = "scripts.install_git_hooks"
    if mod_name in sys.modules:
        del sys.modules[mod_name]
    # Ensure scripts/ is importable
    scripts_dir = str(ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    return importlib.import_module(mod_name)


# ================================================================
#  effective_hooks_dir()
# ================================================================


class TestEffectiveHooksDir:
    """Resolve the directory Git actually runs hooks from."""

    def test_falls_back_to_git_hooks(self):
        """When core.hooksPath is unset, returns .git/hooks."""
        mod = _import()

        def fake_git(args):
            if args == ["config", "core.hooksPath"]:
                raise subprocess.CalledProcessError(1, "git")
            if args == ["rev-parse", "--git-dir"]:
                return ".git"
            raise ValueError(args)

        with patch.object(mod, "git", side_effect=fake_git):
            result = mod.effective_hooks_dir()

        assert result.name == "hooks"
        assert result.is_absolute()

    def test_uses_core_hooks_path_absolute(self):
        mod = _import()

        def fake_git(args):
            if args == ["config", "core.hooksPath"]:
                return "/custom/hooks"
            raise ValueError(args)

        with patch.object(mod, "git", side_effect=fake_git):
            result = mod.effective_hooks_dir()

        # Windows resolves /custom/hooks -> C:/custom/hooks
        assert result.is_absolute()
        assert result.name == "hooks"

    def test_uses_core_hooks_path_relative(self):
        mod = _import()

        def fake_git(args):
            if args == ["config", "core.hooksPath"]:
                return "my-hooks"
            raise ValueError(args)

        with patch.object(mod, "git", side_effect=fake_git):
            with patch.object(mod, "ROOT", Path("/repo")):
                result = mod.effective_hooks_dir()

        assert result == Path("/repo/my-hooks")

    def test_git_dir_relative_resolved_against_root(self):
        mod = _import()

        def fake_git(args):
            if args == ["config", "core.hooksPath"]:
                raise subprocess.CalledProcessError(1, "git")
            if args == ["rev-parse", "--git-dir"]:
                return ".git"
            raise ValueError(args)

        with patch.object(mod, "git", side_effect=fake_git):
            with patch.object(mod, "ROOT", Path("/repo")):
                result = mod.effective_hooks_dir()

        assert result == Path("/repo/.git/hooks")


# ================================================================
#  install_hooks() — exclude
# ================================================================


class TestInstallExclude:
    """The --exclude flag skips named hooks."""

    def _make_source(self, tmp: Path) -> Path:
        src = tmp / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# pre")
        (src / "commit-msg").write_text("# cm")
        (src / "post-commit").write_text("# pc")
        return src

    def _make_dest(self, tmp: Path) -> Path:
        d = tmp / ".git" / "hooks"
        d.mkdir(parents=True)
        return d

    def test_exclude_skips_named_hook(self, tmp_path: Path):
        mod = _import()
        src = self._make_source(tmp_path)
        dest = self._make_dest(tmp_path)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks(exclude=["commit-msg"])

        names = [p.name for p in installed]
        assert "pre-commit" in names
        assert "post-commit" in names
        assert "commit-msg" not in names

    def test_exclude_multiple_hooks(self, tmp_path: Path):
        mod = _import()
        src = self._make_source(tmp_path)
        dest = self._make_dest(tmp_path)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks(exclude=["pre-commit", "post-commit"])

        names = [p.name for p in installed]
        assert names == ["commit-msg"]

    def test_exclude_nonexistent_name_installs_all(self, tmp_path: Path):
        mod = _import()
        src = self._make_source(tmp_path)
        dest = self._make_dest(tmp_path)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks(exclude=["nonexistent"])

        assert len(installed) == 3

    def test_exclude_empty_list_installs_all(self, tmp_path: Path):
        mod = _import()
        src = self._make_source(tmp_path)
        dest = self._make_dest(tmp_path)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks(exclude=[])

        assert len(installed) == 3


# ================================================================
#  install_hooks() — drift detection
# ================================================================


class TestDriftDetection:
    """Only rewrite hooks whose content has changed."""

    def test_first_run_installs_all(self, tmp_path: Path):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# v1")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks()

        assert len(installed) == 1
        assert (dest / "pre-commit").read_text() == "# v1"

    def test_no_rewrite_when_unchanged(self, tmp_path: Path):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# v1")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)
        (dest / "pre-commit").write_text("# v1")
        mtime_before = (dest / "pre-commit").stat().st_mtime

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks()

        assert installed == []
        assert (dest / "pre-commit").stat().st_mtime == mtime_before

    def test_rewrite_on_content_drift(self, tmp_path: Path):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# v2")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)
        (dest / "pre-commit").write_text("# v1")

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks()

        assert len(installed) == 1
        assert (dest / "pre-commit").read_text() == "# v2"

    def test_partial_drift_only_rewrites_changed(self, tmp_path: Path):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "hook-a").write_text("# same")
        (src / "hook-b").write_text("# changed")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)
        (dest / "hook-a").write_text("# same")
        (dest / "hook-b").write_text("# old")

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks()

        names = [p.name for p in installed]
        assert names == ["hook-b"]
        assert (dest / "hook-a").read_text() == "# same"


# ================================================================
#  install_hooks() — executable bits & filtering
# ================================================================


class TestExecutableAndFiltering:
    """Hooks must be executable; hidden files and .md skipped."""

    def test_installed_hooks_are_executable(self, tmp_path: Path):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# hook")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks()

        dest_hook = installed[0]
        mode = dest_hook.stat().st_mode
        if os.name == "nt":
            # Windows: chmod is a no-op but the file must exist and be readable
            assert dest_hook.exists()
            assert os.access(dest_hook, os.R_OK)
        else:
            assert mode & stat.S_IXUSR
            assert mode & stat.S_IXGRP
            assert mode & stat.S_IXOTH

    def test_hidden_files_skipped(self, tmp_path: Path):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / ".hidden").write_text("secret")
        (src / "pre-commit").write_text("# hook")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks()

        assert len(installed) == 1
        assert installed[0].name == "pre-commit"

    def test_md_files_skipped(self, tmp_path: Path):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "README.md").write_text("# docs")
        (src / "pre-commit").write_text("# hook")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks()

        assert len(installed) == 1
        assert installed[0].name == "pre-commit"

    def test_source_dir_missing_returns_none(self, tmp_path: Path):
        mod = _import()
        missing = tmp_path / "nonexistent"

        with patch.object(mod, "SOURCE_DIR", missing):
            result = mod.install_hooks()

        assert result is None

    def test_creates_hooks_dir_if_missing(self, tmp_path: Path):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# hook")
        dest = tmp_path / ".git" / "hooks"  # does not exist yet

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                installed = mod.install_hooks()

        assert dest.exists()
        assert len(installed) == 1


# ================================================================
#  main()
# ================================================================


class TestMain:
    """CLI entry point: argument parsing and output."""

    def test_installs_and_prints(self, tmp_path: Path, capsys):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# hook")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                with patch("sys.argv", ["install_git_hooks.py"]):
                    rc = mod.main()

        assert rc == 0
        out = capsys.readouterr().out
        assert "Installed 1 Git hook(s)" in out
        assert "Hooks are now active" in out

    def test_up_to_date_message(self, tmp_path: Path, capsys):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# hook")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)
        (dest / "pre-commit").write_text("# hook")  # already current

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                with patch("sys.argv", ["install_git_hooks.py"]):
                    rc = mod.main()

        assert rc == 0
        out = capsys.readouterr().out
        assert "already up to date" in out

    def test_exclude_arg_passed_through(self, tmp_path: Path, capsys):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# p")
        (src / "commit-msg").write_text("# c")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                with patch("sys.argv", ["install_git_hooks.py", "--exclude", "pre-commit"]):
                    rc = mod.main()

        assert rc == 0
        assert (dest / "commit-msg").exists()
        assert not (dest / "pre-commit").exists()

    def test_missing_source_returns_1(self, tmp_path: Path, capsys):
        mod = _import()
        missing = tmp_path / "nonexistent"

        with patch.object(mod, "SOURCE_DIR", missing):
            with patch("sys.argv", ["install_git_hooks.py"]):
                rc = mod.main()

        assert rc == 1

    def test_multiple_exclude_flags(self, tmp_path: Path, capsys):
        mod = _import()
        src = tmp_path / ".githooks"
        src.mkdir()
        (src / "pre-commit").write_text("# p")
        (src / "commit-msg").write_text("# c")
        (src / "post-commit").write_text("# pc")
        dest = tmp_path / ".git" / "hooks"
        dest.mkdir(parents=True)

        with patch.object(mod, "SOURCE_DIR", src):
            with patch.object(mod, "effective_hooks_dir", return_value=dest):
                with patch("sys.argv", [
                    "install_git_hooks.py",
                    "--exclude", "pre-commit",
                    "--exclude", "commit-msg",
                ]):
                    rc = mod.main()

        assert rc == 0
        names = [p.name for p in dest.iterdir()]
        assert names == ["post-commit"]
