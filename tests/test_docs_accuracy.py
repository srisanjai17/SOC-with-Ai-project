"""SOC with AI — docs/api/ must match the live OpenAPI schema.

Verifies:
- every endpoint listed in docs/api/*.md exists in the schema (same method + path)
- every schema path is documented exactly once across docs/api/*.md
- docs/api/index.md lists every router file, with the right endpoint count

Requires the server on 127.0.0.1:8002; skipped otherwise.

Run:  python -m pytest tests/test_docs_accuracy.py -v
"""
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = PROJECT_ROOT / "docs" / "api"
OPENAPI_URL = "http://127.0.0.1:8002/openapi.json"

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

ROW_RE = re.compile(r"\|\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\|\s*`([^`]+)`")
LINK_RE = re.compile(r"\]\(\./([^)]+)\.md\)")
COUNT_RE = re.compile(r"\|\s*(\d+)\s*\|\s*`([^`]+)\.md`\s*\|")


class Endpoint(NamedTuple):
    method: str
    path: str


def _fetch_openapi() -> bytes:
    try:
        import urllib.request
        req = urllib.request.Request(OPENAPI_URL, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.read()
    except Exception:
        pytest.skip("Server not running at 127.0.0.1:8002 — cannot validate docs")


def _parse_schema(schema_text: bytes) -> dict[str, Endpoint]:
    """Return {'method:path': Endpoint} for every operation in the OpenAPI schema."""
    schema = json.loads(schema_text.decode("utf-8"))
    result: dict[str, Endpoint] = {}
    for path, operations in schema["paths"].items():
        for method in operations:
            if method in HTTP_METHODS:
                result.setdefault(f"{method}:{path}", Endpoint(method.upper(), path))
    return result


def _parse_docs_file(path: Path) -> dict[str, Endpoint]:
    """Parse a docs/api/*.md endpoint table into {'method:path': Endpoint}."""
    result: dict[str, Endpoint] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = ROW_RE.search(line)
        if not match:
            continue
        method, endpoint_path = match.group(1), match.group(2)
        result.setdefault(f"{method.lower()}:{endpoint_path}", Endpoint(method, endpoint_path))
    return result


def _docs_by_file() -> dict[str, dict[str, Endpoint]]:
    """Return {filename: parsed endpoints} for every docs/api/*.md except index.md."""
    return {
        p.name: _parse_docs_file(p)
        for p in sorted(DOCS_DIR.glob("*.md"))
        if p.name != "index.md"
    }


class TestDocsMatchSchema:
    """docs/api/*.md and the OpenAPI schema must describe the same endpoints."""

    def test_no_docs_file_has_endpoint_not_in_schema(self):
        schema = _parse_schema(_fetch_openapi())
        mismatches = [
            f"{fname}: {ep.method} {ep.path}"
            for fname, docs_eps in _docs_by_file().items()
            for key, ep in docs_eps.items()
            if key not in schema
        ]
        assert not mismatches, (
            "These docs/api/ rows do not appear in the OpenAPI schema:\n"
            + "\n".join(f"  {m}" for m in mismatches[:20])
        )

    def test_no_schema_path_is_missing_from_docs(self):
        schema = _parse_schema(_fetch_openapi())
        documented = {key for docs_eps in _docs_by_file().values() for key in docs_eps}
        missing = [
            f"{ep.method} {ep.path}" for key, ep in schema.items() if key not in documented
        ]
        assert not missing, (
            f"{len(missing)} schema endpoints are not documented in any docs/api/ file:\n"
            + "\n".join(f"  {m}" for m in missing[:20])
        )

    def test_each_schema_path_documented_exactly_once(self):
        documented: dict[str, list[str]] = defaultdict(list)
        for fname, docs_eps in _docs_by_file().items():
            for key in docs_eps:
                documented[key].append(fname)
        duplicates = {key: names for key, names in documented.items() if len(names) > 1}
        assert not duplicates, (
            "These endpoints appear in more than one docs/api/ file:\n"
            + "\n".join(f"  {key} → {', '.join(names)}" for key, names in duplicates.items())
        )


class TestIndexCountsMatch:
    """docs/api/index.md must list every router doc with the correct count."""

    def test_index_endpoint_counts_match_docs_files(self):
        index_text = (DOCS_DIR / "index.md").read_text(encoding="utf-8")
        counts = {f"{fname}.md": int(count) for count, fname in COUNT_RE.findall(index_text)}
        assert counts, "no router rows parsed out of index.md"

        for fname, docs_eps in _docs_by_file().items():
            assert fname in counts, f"{fname} has no row in index.md"
            assert counts[fname] == len(docs_eps), (
                f"{fname}: index.md says {counts[fname]} endpoints "
                f"but the file lists {len(docs_eps)}"
            )

    def test_index_lists_every_router_doc(self):
        index_text = (DOCS_DIR / "index.md").read_text(encoding="utf-8")
        referenced = {f"{name}.md" for name in LINK_RE.findall(index_text)}

        for fname in _docs_by_file():
            assert fname in referenced, f"{fname} is missing from index.md"
