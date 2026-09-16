"""Guard: no E2E test may pass a bare expression string to wait_for_function.

Playwright answers a *bare expression* string with ``eval()`` in the page. The
dashboard ships

    script-src 'self' 'unsafe-inline'

(no ``'unsafe-eval'``), so the eval is refused and the call raises

    EvalError: Evaluating a string as JavaScript violates ... because
    'unsafe-eval' is not an allowed source of script

instead of polling. A *function expression* (``"() => ..."``) is invoked
directly, not eval'd, and works under that CSP.

The failure is easy to reintroduce and only shows up against the real dashboard,
so it is checked statically here. No browser needed.

Run:  python -m pytest tests/e2e/test_wait_for_function_csp.py -q
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

E2E_DIR = Path(__file__).resolve().parent

# A function expression starts with one of these once whitespace is stripped.
SAFE_PREFIXES = ("(", "function", "async")

# This module scans E2E sources; it does not call wait_for_function itself.
SELF = Path(__file__).name


def _module_string_constants(tree: ast.Module) -> dict[str, str]:
    """Module-level ``NAME = "<string>"`` bindings, so constants resolve."""
    constants: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                constants[target.id] = node.value.value
    return constants


def _waited_on_expression(node: ast.Call, constants: dict[str, str]) -> str | None:
    """The literal first argument of a ``wait_for_function(...)`` call."""
    if not node.args:
        return None
    first = node.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    if isinstance(first, ast.Name):
        return constants.get(first.id)
    return None


def _scan() -> tuple[list[str], int]:
    """(offending 'file:line' entries, number of call sites examined)."""
    offenders: list[str] = []
    examined = 0

    for path in sorted(E2E_DIR.glob("*.py")):
        if path.name in (SELF, "conftest.py"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        constants = _module_string_constants(tree)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not isinstance(func, ast.Attribute) or func.attr != "wait_for_function":
                continue
            expression = _waited_on_expression(node, constants)
            if expression is None:
                continue  # not a literal — cannot judge statically
            examined += 1
            if not expression.strip().startswith(SAFE_PREFIXES):
                offenders.append(f"{path.name}:{node.lineno}  {expression[:70]!r}")

    return offenders, examined


def test_no_bare_expression_wait_for_function():
    """Every call site must use a function expression, not a bare expression."""
    offenders, examined = _scan()
    assert not offenders, (
        "wait_for_function was given a bare expression string. Playwright "
        "eval()s those and the dashboard CSP forbids 'unsafe-eval', so they "
        "raise EvalError instead of polling. Wrap them: \"() => <expr>\".\n  "
        + "\n  ".join(offenders)
    )
    assert examined >= 5, (
        f"only {examined} literal wait_for_function call sites found — the "
        "scanner is probably broken, not the suite (it should find the "
        "threat-map, sparkline, service-worker and offline suites)"
    )


@pytest.mark.parametrize(
    "expression,is_safe",
    [
        ("() => typeof window.x === 'function'", True),
        ("async () => (await fetch('/x')).ok", True),
        ("function () { return true; }", True),
        ("  () => document.readyState === 'complete'  ", True),
        ("typeof window.x === 'function'", False),
        ("window.x > 1", False),
        ("navigator.serviceWorker.controller", False),
    ],
)
def test_detector_classifies_expressions(expression, is_safe):
    """Keep the detector honest in both directions."""
    assert expression.strip().startswith(SAFE_PREFIXES) is is_safe
