"""Proof that ``scripts/generate_readme.py`` reproduces the shipped docs.

The generator rebuilds ``README.md`` and ``docs/api/*.md`` from the live
OpenAPI schema. These tests run it in-process and compare its output to the
files on disk **byte-for-byte**, so a schema change that is not reflected in
the docs fails here rather than silently shipping a stale endpoint count.

Unlike ``test_docs_accuracy.py``, nothing here needs a running server: the
schema is produced in-process by importing the application.

Run:  python -m pytest tests/test_generate_readme.py -v
"""
from __future__ import annotations

import importlib
import re
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

SCRIPTS_DIR = PROJECT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

generate_readme = importlib.import_module("generate_readme")

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
ROW_RE = re.compile(r"\|\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\|\s*`([^`]+)`")
COUNT_RE = re.compile(r"\|\s*(\d+)\s*\|\s*`([^`]+)\.md`\s*\|")


@pytest.fixture(scope="module")
def generated() -> dict[str, str]:
    """Everything the generator would write, keyed by repo-relative path."""
    return generate_readme.build()


# --------------------------------------------------------------------------
# The proof: generator output == the docs on disk
# --------------------------------------------------------------------------


def test_generated_output_matches_disk_byte_for_byte(generated):
    """Every generated file must equal the committed copy exactly."""
    drifted = []
    for rel, text in generated.items():
        path = PROJECT_ROOT / rel
        assert path.exists(), f"{rel} is missing from the working tree"
        # read_text() normalises CRLF, matching how --check compares: drift
        # means content drift, not a line-ending policy difference.
        on_disk = path.read_text(encoding="utf-8")
        if on_disk != text:
            drifted.append(rel)

    assert not drifted, (
        "the generator does not reproduce these files byte-for-byte: "
        + ", ".join(sorted(drifted))
        + f"\nRun: python {generate_readme.GENERATOR}"
    )


def test_generated_files_are_exactly_the_expected_set(generated):
    """The generator owns README.md, the router tables and index.md only."""
    expected = {f"docs/api/{doc.filename}" for doc in generate_readme.ROUTER_DOCS}
    expected.add("docs/api/index.md")
    expected.add("README.md")
    assert set(generated) == expected


def test_versioning_guide_is_never_rewritten(generated):
    """The versioning guide is hand-written and must stay out of the output."""
    assert "docs/api/versioning.md" not in generated
    guide = PROJECT_ROOT / "docs/api/versioning.md"
    assert guide.exists(), "the hand-written versioning guide disappeared"
    assert "Versioning" in guide.read_text(encoding="utf-8")


def test_router_files_are_lf_with_trailing_newline(generated):
    """Writes must stay LF and newline-terminated so git sees no churn."""
    for rel, text in generated.items():
        assert "\r\n" not in text, f"{rel} contains CRLF"
        assert text.endswith("\n"), f"{rel} does not end with a newline"


# --------------------------------------------------------------------------
# Cross-checks against the live schema
# --------------------------------------------------------------------------


def test_every_schema_operation_is_documented_exactly_once(generated):
    """docs/api/*.md must cover the schema with no gaps and no duplicates."""
    app = generate_readme.import_app()
    schema_ops, _ = generate_readme.schema_operations(app)

    documented: dict[tuple[str, str], list[str]] = {}
    for rel, text in generated.items():
        if not rel.startswith("docs/api/") or rel.endswith("index.md"):
            continue
        for line in text.splitlines():
            match = ROW_RE.search(line)
            if match:
                documented.setdefault((match.group(1), match.group(2)), []).append(rel)

    missing = sorted(schema_ops - set(documented))
    assert not missing, f"{len(missing)} schema operations are undocumented: {missing[:10]}"

    extra = sorted(set(documented) - schema_ops)
    assert not extra, f"docs list operations that are not in the schema: {extra[:10]}"

    duplicated = {op: files for op, files in documented.items() if len(files) > 1}
    assert not duplicated, f"documented in more than one file: {duplicated}"


def test_index_counts_match_each_router_file(generated):
    """index.md's per-router counts must equal the rows actually listed."""
    index = generated["docs/api/index.md"]
    counts = {f"{name}.md": int(count) for count, name in COUNT_RE.findall(index)}
    assert counts, "no router rows parsed out of index.md"

    for doc in generate_readme.ROUTER_DOCS:
        assert doc.filename in counts, f"{doc.filename} is missing from index.md"
        rows = [
            line
            for line in generated[f"docs/api/{doc.filename}"].splitlines()
            if ROW_RE.search(line)
        ]
        assert counts[doc.filename] == len(rows), (
            f"{doc.filename}: index.md says {counts[doc.filename]} endpoints "
            f"but the file lists {len(rows)}"
        )


def test_index_counts_sum_to_the_schema_total(generated):
    """The published per-router counts must add up to the published total."""
    app = generate_readme.import_app()
    schema_ops, path_count = generate_readme.schema_operations(app)

    index = generated["docs/api/index.md"]
    counts = {f"{name}.md": int(count) for count, name in COUNT_RE.findall(index)}
    assert sum(counts.values()) == len(schema_ops)

    assert f"# API Reference — {len(schema_ops)} Endpoints" in index
    assert f"**{len(schema_ops)} operations across {path_count} paths**" in index


def test_readme_totals_match_the_schema(generated):
    """Every schema-derived number in README.md must agree with the schema."""
    app = generate_readme.import_app()
    schema_ops, path_count = generate_readme.schema_operations(app)
    total = len(schema_ops)
    readme = generated["README.md"]

    assert f"## API Reference — {total} Endpoints" in readme
    assert f"**{total} operations across {path_count} paths**" in readme
    assert f"| API Endpoints (OpenAPI operations) | {total} |" in readme
    assert f"# FastAPI application ({len(generate_readme.ROUTER_DOCS)} routers, {total} endpoints)" in readme


def test_readme_diagram_box_stays_aligned(generated):
    """The endpoint count is padded so the ASCII box keeps its width."""
    width = generate_readme.DIAGRAM_CELL_WIDTH
    lines = [
        line for line in generated["README.md"].splitlines() if "HTTP/JSON" in line
    ]
    assert len(lines) == 1, "the architecture diagram changed shape"

    cells = lines[0].split("\u2502")
    assert len(cells) == 7, "the architecture diagram changed shape"
    cell = cells[3]
    assert len(cell) == width, f"endpoint cell is {len(cell)} wide, expected {width}"
    assert "endpoints" in cell


# --------------------------------------------------------------------------
# Safety properties of the generator itself
# --------------------------------------------------------------------------


def test_ownership_is_deterministic_and_complete(generated):
    """Every operation resolves to a documented router, with no manual gaps."""
    app = generate_readme.import_app()
    schema_ops, _ = generate_readme.schema_operations(app)
    modules = generate_readme.collect_module_operations()
    owners = generate_readme.assign_owners(modules, schema_ops)

    assert set(owners) == schema_ops
    documented = {doc.module for doc in generate_readme.ROUTER_DOCS}
    assert set(owners.values()) <= documented


def test_every_path_has_exactly_one_handler():
    """One handler per endpoint: no path may be registered by two routers.

    A second registration is invisible in the OpenAPI schema (it collapses to
    one operation) but the losing handler is dead code, and FastAPI logs a
    duplicate-operation-ID warning for every collision at startup. This is the
    regression guard for the 18 duplicated paths that were removed.
    """
    modules = generate_readme.collect_module_operations()
    owners: dict[object, list[str]] = {}
    for module, ops in modules.items():
        for op in ops:
            owners.setdefault(op, []).append(module)

    shared = {op: sorted(mods) for op, mods in owners.items() if len(mods) > 1}
    assert not shared, (
        "these paths have more than one handler, so one of them is dead code "
        "and FastAPI will warn about a duplicate operation ID: "
        + "; ".join(f"{op[0]} {op[1]} -> {mods}" for op, mods in sorted(shared.items()))
    )


def test_shared_endpoint_owner_table_is_empty():
    """The pin table is only for live collisions, so it must stay empty."""
    assert generate_readme.SHARED_ENDPOINT_OWNER == {}, (
        "SHARED_ENDPOINT_OWNER still pins paths that no longer collide: "
        + ", ".join(
            f"{op[0]} {op[1]} -> {owner}"
            for op, owner in sorted(generate_readme.SHARED_ENDPOINT_OWNER.items())
        )
    )


def test_unlisted_shared_endpoint_fails_loudly(monkeypatch):
    """A path defined by two routers with no pinned owner must be an error."""
    op = ("GET", "/api/invented/collision")
    modules = {"ai": {op: "From ai"}, "network": {op: "From network"}}
    monkeypatch.setattr(
        generate_readme, "SHARED_ENDPOINT_OWNER", dict(generate_readme.SHARED_ENDPOINT_OWNER)
    )
    with pytest.raises(generate_readme.GenerationError) as excinfo:
        generate_readme.assign_owners(modules, {op})
    assert "SHARED_ENDPOINT_OWNER" in str(excinfo.value)


def test_pinned_owner_must_actually_define_the_path(monkeypatch):
    """A stale pin must fail rather than silently documenting nothing."""
    op = ("GET", "/api/invented/pin")
    # Two documented routers define it, but the pin names a third.
    modules = {"ai": {op: "From ai"}, "network": {op: "From network"}}
    table = dict(generate_readme.SHARED_ENDPOINT_OWNER)
    table[op] = "security"
    monkeypatch.setattr(generate_readme, "SHARED_ENDPOINT_OWNER", table)
    with pytest.raises(generate_readme.GenerationError) as excinfo:
        generate_readme.assign_owners(modules, {op})
    assert "does not define it" in str(excinfo.value)


def test_undocumented_router_is_reported():
    """A schema operation owned by no documented router must be an error."""
    op = ("GET", "/api/invented/orphan")
    modules = {"nowhere": {op: "Nowhere"}}
    with pytest.raises(generate_readme.GenerationError) as excinfo:
        generate_readme.assign_owners(modules, {op})
    assert "documented router" in str(excinfo.value)


# --------------------------------------------------------------------------
# CLI behaviour
# --------------------------------------------------------------------------


def test_help_exits_zero():
    """``--help`` must work: tests/test_readme_setup.py depends on it."""
    with pytest.raises(SystemExit) as excinfo:
        generate_readme.main(["--help"])
    assert excinfo.value.code == 0


def test_check_mode_passes_on_a_clean_tree():
    """--check is the CI gate; it must be green on the shipped docs."""
    assert generate_readme.main(["--check", "--quiet"]) == 0


def test_check_mode_detects_drift(generated, tmp_path, monkeypatch, capsys):
    """A single edited file must make --check fail with a non-zero exit."""
    for rel, text in generated.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")

    # Drift one file, and only one.
    victim = tmp_path / "docs" / "api" / "index.md"
    victim.write_text(
        victim.read_text(encoding="utf-8").replace("426 Endpoints", "999 Endpoints"),
        encoding="utf-8",
        newline="\n",
    )

    monkeypatch.setattr(generate_readme, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(generate_readme, "README_PATH", tmp_path / "README.md")

    assert generate_readme.main(["--check", "--quiet"]) == 1
    assert "DRIFT docs/api/index.md" in capsys.readouterr().out
