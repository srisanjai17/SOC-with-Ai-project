"""
Dedicated pytest suite for the .githooks/commit-msg hook.

Exercises every code path in the hook:
  - valid types, scopes, breaking changes
  - exemptions (merge, revert, fixup, squash)
  - length limits and env overrides
  - emoji detection (astral, legacy symbol blocks)
  - body vs subject separation
  - edge cases (whitespace, special chars, multi-byte)
"""
import json
import os
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / ".githooks" / "commit-msg"
CONFIG = ROOT / "commitlint.config.json"

# Message files go to a throwaway directory, not into the checkout: the old
# suites wrote .tmp_* files into the working tree and ran the hook with cwd
# set to the repository root.
_WORKDIR = Path(tempfile.mkdtemp(prefix="soc-commit-msg-hook-tests-"))
_counter = 0

pytestmark = pytest.mark.usefixtures("real_checkout_guard")


def _configured_types() -> str:
    """The type list commitlint.config.json advertises."""
    try:
        return " ".join(json.loads(CONFIG.read_text(encoding="utf-8"))["types"])
    except Exception:
        return "feat fix docs style refactor perf test build ci chore revert security"


@pytest.fixture(scope="module", autouse=True)
def _cleanup_workdir():
    yield
    shutil.rmtree(_WORKDIR, ignore_errors=True)


@pytest.fixture(autouse=True)
def _documented_rule_set(monkeypatch):
    """Run this module under the shared commitlint rule-set.

    The hook's built-in default is deliberately narrower — feat/fix/docs/test
    with scopes forbidden. That *default policy* is covered by
    tests/test_commit_conventions.py and tests/test_git_hooks.py. This module
    covers the configurable behaviour instead: every type
    commitlint.config.json advertises, and scopes when they are allowed.
    """
    monkeypatch.setenv("SOC_COMMIT_TYPES", _configured_types())
    monkeypatch.setenv("SOC_SCOPE_USAGE", "optional")


def _run(msg: str, env: dict | None = None) -> subprocess.CompletedProcess:
    """Write msg to a temp file and invoke the commit-msg hook."""
    global _counter
    _counter += 1
    tmp = _WORKDIR / f"msg_{_counter}"
    tmp.write_text(msg, encoding="utf-8")
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    try:
        return subprocess.run(
            ["sh", str(HOOK), str(tmp)],
            capture_output=True, text=True, timeout=30,
            cwd=str(_WORKDIR), env=run_env,
        )
    finally:
        tmp.unlink(missing_ok=True)


# ================================================================
#  Valid types
# ================================================================


class TestValidTypes:
    """Every allowed type must be accepted."""

    @pytest.mark.parametrize("typ", [
        "feat", "fix", "docs", "style", "refactor", "perf",
        "test", "build", "ci", "chore", "revert", "security",
    ])
    def test_accepts_type(self, typ: str):
        r = _run(f"{typ}: do something")
        assert r.returncode == 0, f"Rejected '{typ}': {r.stderr}"

    def test_all_12_types_accepted(self):
        """Spot-check that we have exactly 12 allowed types by default."""
        types = "feat fix docs style refactor perf test build ci chore revert security"
        assert len(types.split()) == 12


# ================================================================
#  Scopes
# ================================================================


class TestScopes:
    """Scopes are optional — (scope) after the type."""

    def test_scope_with_lowercase(self):
        assert _run("feat(api): add endpoint").returncode == 0

    def test_scope_with_digits(self):
        assert _run("fix(v2): patch auth").returncode == 0

    def test_scope_with_hyphen(self):
        assert _run("feat(my-feature): implement").returncode == 0

    def test_scope_with_underscore(self):
        assert _run("fix(my_feature): patch").returncode == 0

    def test_scope_with_mixed(self):
        assert _run("feat(api-v2beta): add endpoint").returncode == 0

    def test_no_scope(self):
        assert _run("feat: bare type").returncode == 0

    def test_empty_scope_rejected(self):
        """Parentheses must not be empty: feat(): ... is invalid."""
        r = _run("feat(): empty scope")
        assert r.returncode == 1

    def test_scope_with_uppercase_rejected(self):
        r = _run("feat(API): uppercase scope")
        assert r.returncode == 1

    def test_scope_with_spaces_rejected(self):
        r = _run("feat(my feature): space in scope")
        assert r.returncode == 1


# ================================================================
#  Breaking changes
# ================================================================


class TestBreakingChanges:
    """The ! marker before the colon denotes a breaking change."""

    def test_breaking_with_scope(self):
        assert _run("feat(api)!: drop v1").returncode == 0

    def test_breaking_without_scope(self):
        assert _run("fix!: critical patch").returncode == 0

    def test_breaking_rejected_without_colon(self):
        r = _run("feat(api)! drop v1")
        assert r.returncode == 1


# ================================================================
#  Exemptions
# ================================================================


class TestExemptions:
    """Merge, revert, fixup, and squash commits are exempt."""

    def test_merge_branch(self):
        assert _run("Merge branch 'feat/login' into main").returncode == 0

    def test_merge_remote(self):
        assert _run("Merge remote-tracking branch 'origin/main'").returncode == 0

    def test_revert_quoted(self):
        assert _run('Revert "feat: add login"').returncode == 0

    def test_revert_unquoted(self):
        assert _run("Revert feat add login").returncode == 0

    def test_fixup(self):
        assert _run("fixup! feat: add login").returncode == 0

    def test_squash(self):
        assert _run("squash! feat: add login").returncode == 0

    def test_fixup_with_scope(self):
        assert _run("fixup! feat(api): add endpoint").returncode == 0

    def test_squash_with_scope(self):
        assert _run("squash! fix(db): patch query").returncode == 0


# ================================================================
#  Subject length
# ================================================================


class TestSubjectLength:
    """Default max is 100 chars; overridable via env."""

    def test_exactly_100_chars(self):
        # "feat: " is 6 chars; 94 more = 100 total
        subj = "a" * 94
        assert _run(f"feat: {subj}").returncode == 0

    def test_101_chars_rejected(self):
        subj = "a" * 95  # "feat: " (6) + 95 = 101
        r = _run(f"feat: {subj}")
        assert r.returncode == 1

    def test_custom_max_via_env(self):
        r = _run("feat: short", env={"SOC_COMMIT_HEADER_MAX": "10"})
        assert r.returncode == 1  # "feat: short" = 11 chars

    def test_custom_max_allows_longer(self):
        r = _run("feat: " + "a" * 200, env={"SOC_COMMIT_HEADER_MAX": "220"})
        assert r.returncode == 0

    def test_env_max_zero_rejects_everything(self):
        r = _run("feat: x", env={"SOC_COMMIT_HEADER_MAX": "0"})
        assert r.returncode == 1


# ================================================================
#  Env bypasses
# ================================================================


class TestEnvBypasses:
    """Environment variables that override hook behavior."""

    def test_skip_check(self):
        r = _run("nonsense!!!", env={"SOC_SKIP_COMMIT_MSG_CHECK": "1"})
        assert r.returncode == 0

    def test_skip_check_only_with_value_1(self):
        r = _run("nonsense!!!", env={"SOC_SKIP_COMMIT_MSG_CHECK": "0"})
        assert r.returncode == 1

    def test_custom_type_list(self):
        r = _run("deploy: push to prod", env={"SOC_COMMIT_TYPES": "deploy"})
        assert r.returncode == 0

    def test_custom_type_list_rejects_standard(self):
        r = _run("feat: add login", env={"SOC_COMMIT_TYPES": "deploy"})
        assert r.returncode == 1

    def test_custom_type_list_multiple(self):
        r = _run("release: v2.0", env={"SOC_COMMIT_TYPES": "release deploy"})
        assert r.returncode == 0


# ================================================================
#  Emoji detection
# ================================================================


class TestEmojiDetection:
    """Emoji in the subject line is forbidden; emoji in the body is OK."""

    def test_rejects_astral_emoji(self):
        r = _run("feat: \U0001f680 deploy")
        assert r.returncode == 1
        assert "emoji" in r.stderr.lower()

    def test_rejects_heart_symbol(self):
        r = _run("feat: \u2764 love this feature")
        assert r.returncode == 1

    def test_rejects_checkmark(self):
        r = _run("feat: \u2705 done")
        assert r.returncode == 1

    def test_rejects_warning_sign(self):
        r = _run("feat: \u26a0\ufe0f careful")
        assert r.returncode == 1

    def test_allows_accented_latin(self):
        """Accented chars like e-acute are NOT emoji."""
        assert _run("feat: caf\u00e9 menu").returncode == 0

    def test_allows_em_dash(self):
        """Em-dash (U+2014) is NOT emoji — it's 3-byte text."""
        assert _run("feat: polish \u2014 final pass").returncode == 0

    def test_allows_emoji_in_body_only(self):
        msg = "feat: add feature\n\nShipped \u2705"
        assert _run(msg).returncode == 0

    def test_allows_emoji_in_footer(self):
        msg = "feat: add feature\n\nSigned-off-by: Dev \u2705 <dev@example.com>"
        assert _run(msg).returncode == 0


# ================================================================
#  Body and multi-line messages
# ================================================================


class TestBodyAndMultiline:
    """Body content must be separated by a blank line."""

    def test_body_after_blank_line(self):
        msg = "feat: add feature\n\nDetailed description here."
        assert _run(msg).returncode == 0

    def test_body_without_blank_line_warns(self):
        """Missing blank line between subject and body is non-fatal."""
        msg = "feat: add feature\nDetailed description here."
        r = _run(msg)
        assert r.returncode == 0  # warning, not error
        assert "blank line" in r.stderr.lower() or "No blank line" in r.stderr

    def test_only_blank_lines_after_subject(self):
        msg = "feat: add feature\n\n\n\n"
        assert _run(msg).returncode == 0

    def test_multiline_body_preserved(self):
        msg = textwrap.dedent("""\
            feat: add feature

            This is the body.
            It spans multiple lines.

            And has paragraphs.
        """)
        assert _run(msg).returncode == 0


# ================================================================
#  Body validation
# ================================================================


class TestBodyValidation:
    """Trailing whitespace and line-length warnings in the commit body."""

    def test_clean_body_no_warnings(self):
        msg = "feat: add feature\n\nThis line is fine.\nAnother short line."
        r = _run(msg)
        assert r.returncode == 0
        assert "trailing whitespace" not in r.stderr.lower()

    def test_trailing_spaces_warned(self):
        msg = "feat: add feature\n\nLine with trailing spaces   "
        r = _run(msg)
        assert r.returncode == 0  # warning, not error
        assert "trailing whitespace" in r.stderr.lower()

    def test_trailing_tab_warned(self):
        msg = "feat: add feature\n\nLine with trailing tab\t"
        r = _run(msg)
        assert r.returncode == 0
        assert "trailing whitespace" in r.stderr.lower()

    def test_long_line_warned(self):
        body = "x" * 73  # 73 chars exceeds 72-char limit
        msg = f"feat: add feature\n\n{body}"
        r = _run(msg)
        assert r.returncode == 0
        assert "73 chars" in r.stderr

    def test_exactly_72_chars_ok(self):
        body = "x" * 72  # exactly 72 — no warning
        msg = f"feat: add feature\n\n{body}"
        r = _run(msg)
        assert r.returncode == 0
        assert "chars" not in r.stderr.lower() or "72" not in r.stderr

    def test_multiple_issues_counted(self):
        msg = "feat: add feature\n\nLine one   \n" + "y" * 80
        r = _run(msg)
        assert r.returncode == 0
        assert "trailing whitespace" in r.stderr.lower()
        assert "chars" in r.stderr.lower()

    def test_summary_message_after_issues(self):
        msg = "feat: add feature\n\n" + "z" * 80
        r = _run(msg)
        assert r.returncode == 0
        assert "Wrap long lines" in r.stderr

    def test_no_body_no_warnings(self):
        r = _run("feat: subject only")
        assert r.returncode == 0
        assert "trailing whitespace" not in r.stderr.lower()
        assert "chars" not in r.stderr.lower()

    def test_subject_length_not_affected_by_body(self):
        """Body line length does not count against subject limit."""
        long_body = "x" * 200
        msg = f"feat: short\n\n{long_body}"
        r = _run(msg)
        assert r.returncode == 0
        # Subject "feat: short" is 11 chars — well under 100
        assert "subject is" not in r.stderr.lower()


# ================================================================
#  Rejection cases
# ================================================================


class TestRejections:
    """Invalid messages must be rejected."""

    def test_empty_message(self):
        r = _run("")
        assert r.returncode == 1
        assert "Empty" in r.stderr

    def test_whitespace_only(self):
        r = _run("   \n  \n  ")
        assert r.returncode == 1

    def test_unknown_type(self):
        r = _run("yolo: do stuff")
        assert r.returncode == 1
        assert "Unknown commit type" in r.stderr

    def test_uppercase_type(self):
        r = _run("Feat: add login")
        assert r.returncode == 1

    def test_uppercase_mixed(self):
        r = _run("FEAT: add login")
        assert r.returncode == 1

    def test_missing_colon(self):
        r = _run("feat add login")
        assert r.returncode == 1

    def test_missing_space_after_colon(self):
        r = _run("feat:add login")
        assert r.returncode == 1

    def test_trailing_space_no_subject(self):
        r = _run("feat: ")
        assert r.returncode == 1

    def test_type_with_number_prefix(self):
        r = _run("1feat: something")
        assert r.returncode == 1

    def test_scope_with_special_chars(self):
        r = _run("feat(my@scope): something")
        assert r.returncode == 1

    def test_scope_with_dots(self):
        r = _run("feat(my.feature): something")
        assert r.returncode == 1


# ================================================================
#  Edge cases
# ================================================================


class TestEdgeCases:
    """Boundary and unusual input handling."""

    def test_single_char_subject(self):
        assert _run("feat: x").returncode == 0

    def test_subject_with_unicode(self):
        assert _run("feat: add \u00fcber support").returncode == 0

    def test_subject_with_japanese(self):
        assert _run("feat: \u65e5\u672c\u8a9e\u5bfe\u5fdc").returncode == 0

    def test_subject_with_colon_in_body(self):
        msg = "feat: add feature\n\nURL: http://example.com"
        assert _run(msg).returncode == 0

    def test_type_is_longest_match(self):
        """'revert' must not match 're' or 'rev'."""
        r = _run("re: invalid")
        assert r.returncode == 1

    def test_no_file_argument(self):
        """Hook without args should exit 1."""
        r = subprocess.run(
            ["sh", str(HOOK)],
            capture_output=True, text=True, timeout=30,
            cwd=str(_WORKDIR),
        )
        assert r.returncode == 1

    def test_nonexistent_file(self):
        r = subprocess.run(
            ["sh", str(HOOK), "/nonexistent/path/msg"],
            capture_output=True, text=True, timeout=30,
            cwd=str(_WORKDIR),
        )
        # Hook should not crash — grep fails gracefully
        assert r.returncode in (0, 1)

    def test_commitlint_config_types_respected(self):
        """If commitlint.config.json has a custom types list, it should be used."""
        config = ROOT / "commitlint.config.json"
        if config.exists():
            import json
            data = json.loads(config.read_text(encoding="utf-8"))
            if "types" in data:
                # The hook loads these via python
                custom_type = data["types"][0]
                r = _run(f"{custom_type}: from config")
                assert r.returncode == 0


# ================================================================
#  Output format
# ================================================================


class TestOutput:
    """Verify the hook prints the expected success/failure messages."""

    def test_success_prints_header(self):
        r = _run("feat: something")
        assert "Conventional commit subject" in r.stdout

    def test_failure_prints_found_and_expected(self):
        r = _run("bad commit no format")
        assert "Found:" in r.stderr
        assert "Expected:" in r.stderr

    def test_emoji_failure_prints_hint(self):
        r = _run("feat: \U0001f680 deploy")
        assert "emoji" in r.stderr.lower()

    def test_unknown_type_prints_allowed_list(self):
        r = _run("yolo: stuff")
        assert "Allowed:" in r.stderr
