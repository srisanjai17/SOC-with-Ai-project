#!/usr/bin/env python3
"""Regenerate README.md and docs/api/*.md from the live OpenAPI schema.

What it writes
--------------
* ``docs/api/<router>.md`` — one file per router, every operation as a table row.
* ``docs/api/index.md``     — the router index, with per-router endpoint counts.
* ``README.md``             — only the schema-derived regions (endpoint counts,
                              the API Reference table and the endpoint total in
                              the architecture diagram). The prose is untouched.

``docs/api/versioning.md`` is a hand-written guide and is never rewritten.

Where the data comes from
-------------------------
The endpoint *set* comes from the live OpenAPI schema (``app.openapi()``) — the
same schema the server publishes at ``/openapi.json``. That yields the
operation/path totals and the canonical path spelling (a Starlette
``/static/{file_path:path}`` route is published by OpenAPI as
``/static/{file_path}``).

Ownership and descriptions come from the router definitions in
``src/api/routers/*.py`` (plus the routes registered directly on the app, which
are documented as ``pages``). The schema alone cannot supply those: when the
same path is implemented in two routers, FastAPI collapses it to a single
schema entry and the losing handler disappears. Walking the routers keeps the
owning module, and each row's description is that module's own route summary.
Where a path is defined by several routers the owner is pinned explicitly in
``SHARED_ENDPOINT_OWNER`` (currently empty: every path has exactly one
handler); an unlisted collision is a hard error rather than a silent
mis-assignment.

Usage
-----
    python scripts/generate_readme.py            # rewrite the docs
    python scripts/generate_readme.py --check    # exit 1 if docs have drifted
    python scripts/generate_readme.py --quiet    # only print drift
"""

from __future__ import annotations

import argparse
import difflib
import importlib
import inspect
import pkgutil
import re
import sys
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

GENERATOR = "scripts/generate_readme.py"
DOCS_DIR = PROJECT_ROOT / "docs" / "api"
README_PATH = PROJECT_ROOT / "README.md"

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

# An operation, e.g. ("GET", "/api/health"). Paths use the OpenAPI spelling.
Op = tuple[str, str]


@dataclass(frozen=True)
class RouterDoc:
    """One generated docs/api/ file, and the router module that owns it."""

    module: str
    filename: str
    title: str
    description: str


@dataclass(frozen=True)
class GuideDoc:
    """A hand-written docs/api/ file that the index advertises but never rewrites."""

    filename: str
    title: str
    description: str


# Order here is the order the files are listed in docs/api/index.md and in the
# README API Reference table. Do not reorder casually: it is the published order.
ROUTER_DOCS: tuple[RouterDoc, ...] = (
    RouterDoc(
        "pages",
        "pages.md",
        "Pages & Public Endpoints",
        "Login, dashboard, health check and lazy-loaded dashboard fragments — no authentication required",
    ),
    RouterDoc(
        "monitoring",
        "monitoring.md",
        "Prometheus & Grafana",
        "Prometheus metrics and Grafana provisioning",
    ),
    RouterDoc(
        "auth",
        "auth.md",
        "Auth, Users & Sessions",
        "Login/logout, users, roles, API keys and 2FA",
    ),
    RouterDoc(
        "alerts",
        "alerts.md",
        "Alert Triage, Chat & Feedback",
        "AI triage pipeline, chatbot, analyst feedback loop and triage statistics",
    ),
    RouterDoc(
        "ai",
        "ai.md",
        "AI Models, Learning & Behavior",
        "Six-model ensemble, adaptive learning, drift detection, model monitoring and behavioral profiling",
    ),
    RouterDoc(
        "network",
        "network.md",
        "Network Monitoring & Watchdog",
        "Watchdog, capture engine, sensor, devices, flows, interfaces, incidents, defense and auto-isolation",
    ),
    RouterDoc(
        "security",
        "security.md",
        "Security, Threat Intel & Response",
        "Threat intelligence, IOC enrichment, kill chain, firewall, phishing and file scanning",
    ),
    RouterDoc(
        "intelligence",
        "intelligence.md",
        "Threat Intelligence Feeds",
        "External intel feed configuration and synchronization",
    ),
    RouterDoc(
        "hunting",
        "hunting.md",
        "Threat Hunting & Playbooks",
        "Proactive hunting queries and SOAR playbook execution",
    ),
    RouterDoc(
        "reports",
        "reports.md",
        "Reports, Compliance & Audit",
        "SOC report generation, scheduling, compliance frameworks and the audit trail",
    ),
    RouterDoc(
        "websockets",
        "websockets.md",
        "Webhooks & WebSockets",
        "Outbound webhook delivery and live WebSocket streaming",
    ),
    RouterDoc(
        "system",
        "system.md",
        "System & Notifications",
        "Health, metrics, theme, notifications and command palette",
    ),
    RouterDoc(
        "admin",
        "admin.md",
        "Admin & Elevation",
        "Privileged actions, elevation and administrative audit",
    ),
    RouterDoc(
        "power",
        "power.md",
        "Power Features & Forensics",
        "Advanced network forensics and power-user tooling",
    ),
)

# Guides live in docs/api/ but carry no endpoints, so they are listed with a
# count of 0 and their file is left to the author.
GUIDE_DOCS: tuple[GuideDoc, ...] = (
    GuideDoc(
        "versioning.md",
        "Versioning & Migration",
        "API version policy, deprecation timeline and the v1 → v2 migration guide",
    ),
)

# Escape hatch for paths implemented in more than one router. A path
# registered twice collapses to one OpenAPI operation, so the docs would have
# to name a single owner; an unlisted collision is therefore a hard error
# rather than a silent mis-assignment. The table is empty because every path
# now has exactly one handler (the 18 duplicate registrations were removed), so
# any entry here would be stale. A new collision fails the run until an owner
# is chosen deliberately — which is also how the "one handler per path"
# invariant is protected. tests/test_generate_readme.py asserts this is empty.
SHARED_ENDPOINT_OWNER: dict[Op, str] = {}

# Starlette path params can carry a converter ({file_path:path}) which OpenAPI
# publishes without it ({file_path}). Normalise so both spellings compare equal.
_CONVERTER_RE = re.compile(r"\{([^{}:]+):[^{}]+\}")

_PLACEHOLDER_RE = re.compile(r"\{[^{}]+\}")


class GenerationError(RuntimeError):
    """Raised when the docs cannot be generated unambiguously."""


def normalise_path(path: str) -> str:
    """Return the OpenAPI spelling of a router path."""
    return _CONVERTER_RE.sub(r"{\1}", path)


def _summary(route) -> str:
    """The one-line summary FastAPI shows for a route.

    ``APIRoute.summary`` is already resolved at construction (explicit
    ``summary=``, else the docstring's first line, else the title-cased handler
    name); the fallbacks below only cover routes built by hand.
    """
    summary = getattr(route, "summary", None)
    if summary:
        return summary.strip()
    doc = inspect.getdoc(route.endpoint) or ""
    if doc:
        return doc.splitlines()[0].strip()
    return route.endpoint.__name__.replace("_", " ").title()


def _routes_of(router) -> list:
    from fastapi.routing import APIRoute

    return [r for r in router.routes if isinstance(r, APIRoute)]


def _collect(router) -> dict[Op, str]:
    """Map every published operation of a router to its summary.

    First registration wins, which is what the committed docs reflect: a path
    registered twice keeps the summary of the earlier handler.
    """
    ops: dict[Op, str] = {}
    for route in _routes_of(router):
        if not getattr(route, "include_in_schema", True):
            continue
        for method in route.methods or ():
            if method.upper() not in HTTP_METHODS:
                continue
            ops.setdefault((method.upper(), normalise_path(route.path)), _summary(route))
    return ops


def collect_module_operations() -> dict[str, dict[Op, str]]:
    """{module name: {operation: summary}} for every router plus ``pages``.

    ``pages`` are the routes mounted directly on the application (dashboard,
    login, health, fragments) rather than on an APIRouter.
    """
    from fastapi import APIRouter
    from fastapi.routing import APIRoute

    routers_pkg = importlib.import_module("src.api.routers")
    modules: dict[str, dict[Op, str]] = {}

    for info in pkgutil.iter_modules(routers_pkg.__path__):
        module = importlib.import_module(f"src.api.routers.{info.name}")
        ops: dict[Op, str] = {}
        for value in vars(module).values():
            if isinstance(value, APIRouter):
                for op, summary in _collect(value).items():
                    ops.setdefault(op, summary)
        if ops:
            modules[info.name] = ops

    app = import_app()
    pages: dict[Op, str] = {}
    for route in app.routes:
        if not isinstance(route, APIRoute) or not getattr(route, "include_in_schema", True):
            continue
        for op, summary in _collect(_SingleRouteHolder(route)).items():
            pages.setdefault(op, summary)
    modules["pages"] = pages

    return modules


class _SingleRouteHolder:
    """Minimal stand-in so a bare APIRoute can reuse :func:`_collect`."""

    def __init__(self, route) -> None:
        self.routes = [route]


def import_app():
    """Import and return the FastAPI application."""
    return importlib.import_module("src.api.routes").app


def schema_operations(app) -> tuple[set[Op], int]:
    """(operations, path count) from the live OpenAPI schema."""
    schema = app.openapi()
    paths = schema.get("paths", {})
    ops = {
        (method.upper(), path)
        for path, item in paths.items()
        for method in item
        if method.upper() in HTTP_METHODS
    }
    return ops, len(paths)


def assign_owners(modules: dict[str, dict[Op, str]], operations: set[Op]) -> dict[Op, str]:
    """Decide which docs file documents each operation."""
    documented_modules = {doc.module for doc in ROUTER_DOCS}
    owners: dict[Op, str] = {}
    unowned: list[Op] = []

    for op in sorted(operations):
        candidates = [m for m, ops in modules.items() if op in ops]
        if not candidates:
            unowned.append(op)
            continue
        in_docs = [m for m in candidates if m in documented_modules]
        if not in_docs:
            unowned.append(op)
            continue
        if len(in_docs) == 1:
            owners[op] = in_docs[0]
            continue
        pinned = SHARED_ENDPOINT_OWNER.get(op)
        if pinned is None:
            raise GenerationError(
                f"{op[0]} {op[1]} is defined by more than one router ({', '.join(sorted(candidates))}) "
                "and has no entry in SHARED_ENDPOINT_OWNER. Add one naming the module whose "
                "handler should be documented."
            )
        if pinned not in in_docs:
            raise GenerationError(
                f"SHARED_ENDPOINT_OWNER pins {op[0]} {op[1]} to '{pinned}', "
                f"but that router does not define it (candidates: {', '.join(sorted(candidates))})."
            )
        owners[op] = pinned

    if unowned:
        listed = "\n".join(f"  {m} {p}" for m, p in unowned[:20])
        raise GenerationError(
            f"{len(unowned)} schema operation(s) belong to no documented router:\n{listed}\n"
            "Either register the route in a src/api/routers/ module, or add a ROUTER_DOCS entry."
        )
    return owners


def _sort_key(op: Op) -> tuple[str, str]:
    """Plain (path, method) ordering — the order the committed docs use."""
    return (op[1], op[0])


def render_router_file(doc: RouterDoc, ops: dict[Op, str]) -> str:
    """Render one docs/api/<router>.md."""
    lines = [
        f"# {doc.title}",
        "",
        f"> {doc.description}.",
        "",
        f"**{len(ops)} endpoints** | Source: OpenAPI schema | Generator: `{GENERATOR}`",
        "",
        "| Method | Endpoint | Description |",
        "|--------|----------|-------------|",
    ]
    for op in sorted(ops, key=_sort_key):
        lines.append(f"| {op[0]} | `{op[1]}` | {ops[op]} |")
    return "\n".join(lines) + "\n"


def render_index(operations: int, paths: int, counts: dict[str, int]) -> str:
    """Render docs/api/index.md."""
    lines = [
        f"# API Reference — {operations} Endpoints",
        "",
        f"**{operations} operations across {paths} paths**, generated from the live "
        f"OpenAPI schema by `{GENERATOR}`.",
        "",
        "Interactive Swagger docs: `http://localhost:8002/docs`",
        "",
        "## Routers & Guides",
        "",
        "| Router | Description | Endpoints | File |",
        "|--------|-------------|-----------|------|",
    ]
    for doc in ROUTER_DOCS:
        lines.append(
            f"| [{doc.title}](./{doc.filename}) | {doc.description} | "
            f"{counts[doc.filename]} | `{doc.filename}` |"
        )
    for guide in GUIDE_DOCS:
        lines.append(
            f"| [{guide.title}](./{guide.filename}) | {guide.description} | "
            f"0 | `{guide.filename}` |"
        )
    return "\n".join(lines) + "\n"


DIAGRAM_CELL_WIDTH = 17
"""Inner width of the endpoint box in the README architecture diagram."""


def _replace_once(text: str, pattern: re.Pattern, replacement, label: str) -> str:
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        raise GenerationError(
            f"README region '{label}' matched {len(matches)} times, expected exactly 1. "
            "The region was edited or removed; update README.md or the pattern in "
            f"{GENERATOR}."
        )
    return pattern.sub(replacement, text, count=1)


def patch_readme(text: str, operations: int, paths: int, counts: dict[str, int]) -> str:
    """Rewrite only the schema-derived regions of README.md."""
    router_count = len(ROUTER_DOCS)

    # 1. architecture diagram: the endpoint count sits in a fixed-width box
    cell = f"{operations} endpoints".center(DIAGRAM_CELL_WIDTH)
    text = _replace_once(
        text,
        re.compile(r"(\u2502  HTTP/JSON  \u2502).{17}(\u2502  ws://)"),
        lambda m: m.group(1) + cell + m.group(2),
        "architecture diagram endpoint count",
    )

    # 2. repository tree
    def _tree(m: re.Match) -> str:
        return f"{m.group(1)}{router_count} routers, {operations} endpoints{m.group(4)}"

    text = _replace_once(
        text,
        re.compile(r"(# FastAPI application \()(\d+) routers, (\d+) endpoints(\))"),
        _tree,
        "repository tree router/endpoint count",
    )

    # 3. key metrics table
    text = _replace_once(
        text,
        re.compile(r"(\| API Endpoints \(OpenAPI operations\) \| )\d+( \|)"),
        lambda m: f"{m.group(1)}{operations}{m.group(2)}",
        "key metrics endpoint count",
    )

    # 4. API Reference heading
    text = _replace_once(
        text,
        re.compile(r"(## API Reference — )\d+( Endpoints)"),
        lambda m: f"{m.group(1)}{operations}{m.group(2)}",
        "API Reference heading",
    )

    # 5. API Reference subtitle
    text = _replace_once(
        text,
        re.compile(
            r"(\*\*)\d+( operations across )\d+( paths\*\*, generated from the live "
            r"OpenAPI schema by )`" + re.escape(GENERATOR) + r"`(\.)"
        ),
        lambda m: f"{m.group(1)}{operations}{m.group(2)}{paths}{m.group(3)}"
        f"`{GENERATOR}`{m.group(4)}",
        "API Reference subtitle",
    )

    # 6. API Reference router table
    rows = "\n".join(
        f"| {doc.title} | {counts[doc.filename]} | [`{doc.filename}`](docs/api/{doc.filename}) |"
        for doc in ROUTER_DOCS
    )
    text = _replace_once(
        text,
        re.compile(r"(\| Router \| Endpoints \| Docs \|\n\|--------\|-----------\|------\|\n)((?:\|.*\n)+)"),
        lambda m: m.group(1) + rows + "\n",
        "API Reference router table",
    )

    return text


def build(targets: dict[str, str] | None = None) -> dict[str, str]:
    """Generate the docs. Returns {relative path: full text}."""
    app = import_app()
    schema_ops, path_count = schema_operations(app)
    operation_count = len(schema_ops)
    modules = collect_module_operations()

    module_union = set().union(*(set(ops) for ops in modules.values())) if modules else set()
    if module_union != schema_ops:
        missing = sorted(schema_ops - module_union)[:10]
        extra = sorted(module_union - schema_ops)[:10]
        raise GenerationError(
            "the routers do not agree with the OpenAPI schema: "
            f"{operation_count} schema operations vs {len(module_union)} router operations.\n"
            f"  in schema only: {missing}\n"
            f"  in routers only: {extra}"
        )

    owners = assign_owners(modules, schema_ops)

    by_file: dict[str, dict[Op, str]] = {doc.filename: {} for doc in ROUTER_DOCS}
    filename_of = {doc.module: doc.filename for doc in ROUTER_DOCS}
    for op, owner in owners.items():
        by_file[filename_of[owner]][op] = modules[owner][op]

    counts = {name: len(ops) for name, ops in by_file.items()}

    generated: dict[str, str] = {}
    for doc in ROUTER_DOCS:
        generated[f"docs/api/{doc.filename}"] = render_router_file(doc, by_file[doc.filename])
    generated["docs/api/index.md"] = render_index(operation_count, path_count, counts)
    generated["README.md"] = patch_readme(
        README_PATH.read_text(encoding="utf-8"), operation_count, path_count, counts
    )

    if targets is not None:
        generated = {k: v for k, v in generated.items() if k in targets}
    return generated


def _read(path: Path) -> str:
    """Read as text with CRLF normalised away.

    ``--check`` compares content, not line-ending policy: a fresh Windows
    checkout may legitimately have CRLF in the working tree while the committed
    blob is LF. Writes always emit LF.
    """
    return path.read_text(encoding="utf-8")


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def main(argv: list[str] | None = None) -> int:
    # The architecture diagram and command output contain box-drawing and arrow
    # characters; legacy Windows consoles default to cp1252 and would raise.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass

    parser = argparse.ArgumentParser(
        prog=GENERATOR,
        description="Regenerate README.md and docs/api/*.md from the live OpenAPI schema.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="report drift and exit 1 instead of writing (for CI)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="only report problems",
    )
    args = parser.parse_args(argv)

    try:
        generated = build()
    except GenerationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    drifted: list[str] = []
    for rel, text in generated.items():
        path = PROJECT_ROOT / rel
        current = _read(path) if path.exists() else None
        if current == text:
            if not args.quiet:
                print(f"  ok    {rel} ({len(text.splitlines())} lines)")
            continue
        drifted.append(rel)
        if args.check:
            print(f"  DRIFT {rel}")
            if current is not None:
                diff = difflib.unified_diff(
                    current.splitlines(),
                    text.splitlines(),
                    fromfile=f"a/{rel}",
                    tofile=f"b/{rel}",
                    lineterm="",
                )
                for line in list(diff)[:40]:
                    print(f"        {line}")
        else:
            _write(path, text)
            print(f"  wrote {rel} ({len(text.splitlines())} lines)")

    if args.check and drifted:
        print(
            f"\n{len(drifted)} file(s) are out of date. "
            f"Run: python {GENERATOR}",
            file=sys.stderr,
        )
        return 1

    if not args.quiet:
        if drifted:
            print(f"\n{len(drifted)} file(s) written.")
        else:
            print("\nAll generated docs are up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
