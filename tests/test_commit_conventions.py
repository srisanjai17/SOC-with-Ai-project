"""
Regression tests for commit-msg hook conventions.

Organised by the four enforcement areas the hook checks:
  1. Emoji detection     (subject emoji ban — astral + legacy symbols)
  2. Scope policy        (scopeUsage: forbidden — no parentheses)
  3. Subject length      (header max 100 chars, env-overridable)
  4. Exemptions          (merge, revert, fixup!, squash! pass through)

Run with:  pytest tests/test_commit_conventions.py -v
"""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / ".githooks" / "commit-msg"

# Message files are written to a throwaway directory, never into the checkout.
# The old suites littered the working tree with .tmp_* files and ran the hook
# with cwd set to the repository root; nothing here touches the real repo.
_WORKDIR = Path(tempfile.mkdtemp(prefix="soc-commit-msg-tests-"))
_counter = 0

pytestmark = pytest.mark.usefixtures("real_checkout_guard")


@pytest.fixture(scope="module", autouse=True)
def _cleanup_workdir():
    yield
    shutil.rmtree(_WORKDIR, ignore_errors=True)


def _run(msg: str, env: dict | None = None) -> subprocess.CompletedProcess:
    """Invoke the commit-msg hook on a temp file containing *msg*."""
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


def ok(msg: str, **kw) -> None:
    """Assert the hook accepts *msg*."""
    r = _run(msg, **kw)
    assert r.returncode == 0, f"Expected OK but got:\n{r.stderr}"


def rejected(msg: str, **kw) -> None:
    """Assert the hook rejects *msg*."""
    r = _run(msg, **kw)
    assert r.returncode == 1, f"Expected rejection but got:\n{r.stdout}"


# ================================================================
#  1. Emoji detection
# ================================================================
# The hook scans the SUBJECT line byte-by-byte.  Astral-plane chars
# (4-byte UTF-8, lead byte >= 0xF0) and legacy symbol blocks
# U+2600–27FF, U+2B00–2BFF plus variation selector U+FE0F are
# forbidden.  Accented Latin (2-byte) and em-dash (3-byte) are fine.
# Emoji in the BODY / footer is always allowed.


class TestEmoji:
    """Emoji in the subject is forbidden; emoji in body/footer is OK."""

    # -- must reject ------------------------------------------------

    def test_astral_rocket(self):
        rejected("feat: \U0001f680 deploy")

    def test_astral_party(self):
        rejected("feat: \U0001f389 launch")

    def test_heart_symbol(self):
        rejected("feat: \u2764 love this")

    def test_checkmark(self):
        rejected("feat: \u2705 done")

    def test_warning_sign_with_vs16(self):
        rejected("feat: \u26a0\ufe0f careful")

    def test_magnifying_glass(self):
        rejected("feat: \U0001f50d search")

    def test_lightning_bolt(self):
        rejected("feat: \u26a1 fast path")

    def test_fire_symbol(self):
        rejected("feat: \U0001f525 hot fix")

    def test_thumbs_up(self):
        rejected("feat: \U0001f44d approved")

    def test_skull_on_critical(self):
        rejected("fix: \U0001f480 remove dead code")

    # -- must accept ------------------------------------------------

    def test_accented_latin(self):
        ok("feat: caf\u00e9 menu")

    def test_em_dash(self):
        ok("feat: polish \u2014 final pass")

    def test_en_dash(self):
        ok("feat: range \u2013 1 to 10")

    def test_ellipsis(self):
        ok("feat: wait \u2026 eventually")

    def test_copyright_symbol(self):
        ok("docs: \u00a9 2026 header")

    def test_registered_symbol(self):
        ok("docs: \u00ae mark")

    def test_dollar_sign(self):
        ok("feat: $HOME expansion")

    def test_hash_symbol(self):
        ok("fix: #1234 reference")

    def test_at_sign(self):
        ok("fix: @user mention")

    # -- emoji in body is fine -------------------------------------

    def test_emoji_in_body(self):
        ok("feat: add feature\n\nShipped \u2705")

    def test_emoji_in_footer(self):
        ok("feat: add feature\n\nSigned-off-by: Dev \u2705 <x@y>")

    def test_emoji_in_body_trailing(self):
        ok("feat: add feature\n\nDone \u2705")


# ================================================================
#  2. Scope policy
# ================================================================
# commitlint.config.json sets scopeUsage: "forbidden".
# Any `(scope)` in the subject is rejected.  The ! breaking-change
# marker is fine WITHOUT a scope.


class TestScope:
    """Scopes are forbidden; plain type + subject only."""

    # -- must reject ------------------------------------------------

    def test_lowercase_scope(self):
        rejected("feat(api): add endpoint")

    def test_digit_scope(self):
        rejected("fix(v2): patch auth")

    def test_hyphen_scope(self):
        rejected("feat(my-feature): implement")

    def test_underscore_scope(self):
        rejected("fix(my_feature): patch")

    def test_mixed_scope(self):
        rejected("feat(api-v2beta): add endpoint")

    def test_single_char_scope(self):
        rejected("feat(x): quick thing")

    def test_empty_scope(self):
        rejected("feat(): empty")

    def test_scope_with_uppercase(self):
        rejected("feat(API): uc scope")

    def test_scope_with_spaces(self):
        rejected("feat(my feature): spaced")

    def test_scope_with_special_chars(self):
        rejected("feat(my@scope): bad")

    def test_scope_with_dots(self):
        rejected("feat(my.feature): bad")

    def test_breaking_with_scope(self):
        rejected("feat(api)!: drop v1")

    # -- must accept (no scope) ------------------------------------

    def test_plain_type(self):
        ok("feat: add login page")

    def test_breaking_without_scope(self):
        ok("fix!: critical patch")

    def test_all_4_types_no_scope(self):
        for t in ["feat", "fix", "docs", "test"]:
            ok(f"{t}: something")

    # -- env override -----------------------------------------------

    def test_scope_allowed_via_env(self):
        """SOC_SCOPE_USAGE=optional should permit scopes."""
        ok("feat(api): endpoint", env={"SOC_SCOPE_USAGE": "optional"})


# ================================================================
#  3. Subject length
# ================================================================
# Default max is 100 chars (SOC_COMMIT_HEADER_MAX).


class TestLength:
    """Subject line must not exceed the configured maximum."""

    # -- must accept ------------------------------------------------

    def test_minimum_valid(self):
        ok("feat: x")

    def test_exactly_100_chars(self):
        ok("feat: " + "a" * 94)  # 6 + 94 = 100

    def test_99_chars(self):
        ok("feat: " + "a" * 93)

    # -- must reject ------------------------------------------------

    def test_101_chars_rejected(self):
        rejected("feat: " + "a" * 95)

    def test_200_chars_rejected(self):
        rejected("feat: " + "a" * 194)

    def test_empty_subject_rejected(self):
        rejected("feat: ")

    # -- env override -----------------------------------------------

    def test_custom_max_stricter(self):
        rejected("feat: short", env={"SOC_COMMIT_HEADER_MAX": "10"})

    def test_custom_max_longer(self):
        ok("feat: " + "a" * 200, env={"SOC_COMMIT_HEADER_MAX": "220"})

    def test_custom_max_zero_rejects_all(self):
        rejected("feat: x", env={"SOC_COMMIT_HEADER_MAX": "0"})

    # -- body length is independent ---------------------------------

    def test_long_body_does_not_affect_subject(self):
        ok("feat: short\n\n" + "x" * 500)


# ================================================================
#  4. Exemptions
# ================================================================
# Merge, revert, fixup!, squash! are exempt from all validation.


class TestExemptions:
    """Exempt messages bypass type, scope, length, and emoji checks."""

    # -- merge commits ----------------------------------------------

    def test_merge_branch(self):
        ok("Merge branch 'feat/login' into main")

    def test_merge_remote(self):
        ok("Merge remote-tracking branch 'origin/main'")

    def test_merge_with_scope(self):
        ok("Merge branch 'feat(api)' into main")

    def test_merge_with_emoji(self):
        ok("Merge \U0001f680 feature into main")

    def test_merge_with_long_line(self):
        ok("Merge branch 'very-long-branch-name-with-many-details' into main with lots of extra text that would normally be too long")

    # -- revert commits ---------------------------------------------

    def test_revert_quoted(self):
        ok('Revert "feat: add login"')

    def test_revert_unquoted(self):
        ok("Revert feat add login")

    def test_revert_with_scope(self):
        ok('Revert "feat(api): endpoint"')

    def test_revert_with_emoji(self):
        ok('Revert "\U0001f680 deploy"')

    # -- fixup! commits ---------------------------------------------

    def test_fixup_basic(self):
        ok("fixup! feat: add login")

    def test_fixup_with_scope(self):
        ok("fixup! feat(api): endpoint")

    def test_fixup_with_emoji(self):
        ok("fixup! feat: \U0001f680 deploy")

    def test_fixup_long(self):
        ok("fixup! feat: " + "a" * 200)

    # -- squash! commits --------------------------------------------

    def test_squash_basic(self):
        ok("squash! feat: add login")

    def test_squash_with_scope(self):
        ok("squash! fix(db): patch query")

    def test_squash_with_emoji(self):
        ok("squash! feat: \U0001f389 launch")

    def test_squash_long(self):
        ok("squash! feat: " + "b" * 200)


# ================================================================
#  Sanity: non-exempt messages still validated
# ================================================================


class TestNonExemptStillValidated:
    """Normal commits must still be checked even when exemptions exist."""

    def test_unknown_type_rejected(self):
        rejected("yolo: do stuff")

    def test_uppercase_type_rejected(self):
        rejected("Feat: add login")

    def test_missing_colon_rejected(self):
        rejected("feat add login")

    def test_scope_rejected(self):
        rejected("feat(api): endpoint")

    def test_emoji_rejected(self):
        rejected("feat: \U0001f680 deploy")

    def test_too_long_rejected(self):
        rejected("feat: " + "x" * 200)
