"""The dashboard must load and execute ``dashboard.js`` exactly once per visit.

It used to load twice: ``templates/dashboard.html`` had one script tag and the
lazy-loaded ``showcase`` fragment carried a second one (with a different
``?v=`` cache-buster, so it was not even a cache hit). The fragment's copy was
injected on scroll, which re-ran the whole bootstrap — a second service-worker
registration and a duplicate module chain.

Run:  python -m pytest tests/e2e/test_dashboard_single_load.py -v
"""
from __future__ import annotations

import re

import pytest

DASHBOARD_JS = "/static/dashboard.js"

# Lines dashboard.js logs as it boots. One visit => one of each.
BOOT_LOG = "[SOC] Core module loaded"


@pytest.fixture
def visit(browser, live_server):
    """A first-visit dashboard session with request/console capture.

    Deliberately not the shared ``auth_page`` fixture: the listeners have to be
    attached *before* the dashboard navigates, or the first load's requests are
    already gone. This is also a fresh context, so no service worker controls
    the page on this navigation and the counts below are real network traffic.
    """
    context = browser.new_context(viewport={"width": 1280, "height": 720})
    pg = context.new_page()

    dashboard_urls: list[str] = []
    pg.on(
        "request",
        lambda r: dashboard_urls.append(r.url) if DASHBOARD_JS in r.url else None,
    )

    console: list[str] = []
    pg.on("console", lambda m: console.append(m.text))

    pg.goto(f"{live_server}/login")
    pg.fill("#username", "admin")
    pg.fill("#password", "admin123")
    pg.click("#login-btn")
    pg.wait_for_url("**/", timeout=15000)

    # Scroll the whole page so every lazy fragment (including the showcase,
    # which is the one that duplicated the tag) is fetched and injected.
    for _ in range(6):
        pg.evaluate("window.scrollTo(0, document.body.scrollHeight)")
        pg.wait_for_timeout(700)

    pg.wait_for_timeout(1500)

    yield pg, dashboard_urls, console

    context.close()


def test_dashboard_js_is_fetched_once_per_visit(visit):
    """One visit must produce exactly one fetch of dashboard.js."""
    _, urls, _ = visit
    assert urls, "dashboard.js was never requested — the dashboard did not load"
    assert len(urls) == 1, (
        f"dashboard.js was fetched {len(urls)} times in one visit:\n  "
        + "\n  ".join(urls)
    )


def test_dashboard_js_bootstraps_once_per_visit(visit):
    """Fetching once is not enough — it must not *execute* twice either."""
    _, _, console = visit
    boots = [line for line in console if BOOT_LOG in line]
    assert len(boots) == 1, (
        f"the dashboard module chain booted {len(boots)} times in one visit "
        f"(expected 1)"
    )


def test_only_one_script_tag_loads_dashboard_js(visit):
    """No fragment may carry its own copy of the dashboard bootstrap."""
    pg, _, _ = visit
    tags = pg.evaluate(
        """() => Array.from(document.querySelectorAll('script[src]'))
                        .map(s => s.getAttribute('src'))
                        .filter(src => src.includes('/static/dashboard.js'))"""
    )
    assert len(tags) == 1, f"expected 1 dashboard.js script tag, found: {tags}"


def test_fragments_are_all_injected(visit):
    """Guard the test above: the showcase fragment must really be present.

    Otherwise ``test_only_one_script_tag_loads_dashboard_js`` could pass simply
    because the lazy section never loaded.
    """
    pg, _, _ = visit
    injected = pg.evaluate(
        """() => Array.from(document.querySelectorAll('.lazy-section'))
                        .filter(el => el.classList.contains('lazy-loaded'))
                        .map(el => el.getAttribute('data-fragment'))"""
    )
    assert "showcase" in injected, f"lazy fragments that loaded: {injected}"


def test_reload_does_not_double_load(visit):
    """A second visit goes through the service worker's app-shell cache.

    That path is where a stale cached shell could resurface a duplicate, so the
    counts are re-checked after a reload rather than only on first paint.
    """
    pg, urls, console = visit
    urls.clear()
    console.clear()

    pg.reload(wait_until="load")
    pg.wait_for_timeout(2500)

    dashboard_urls = [u for u in urls if DASHBOARD_JS in u]
    boots = [line for line in console if BOOT_LOG in line]
    assert len(dashboard_urls) == 1, f"reload fetched dashboard.js {len(dashboard_urls)}x"
    assert len(boots) == 1, f"reload booted the module chain {len(boots)}x"

    tags = pg.evaluate(
        """() => Array.from(document.querySelectorAll('script[src]'))
                        .map(s => s.getAttribute('src'))
                        .filter(src => src.includes('/static/dashboard.js'))"""
    )
    assert len(tags) == 1, f"reload left {len(tags)} dashboard.js script tags: {tags}"


TAG_RE = re.compile(r"<script[^>]+src=[\"'][^\"']*dashboard\.js[^\"']*[\"']")
COMMENT_RE = re.compile(r"<!--.*?-->", re.S)


def _strip_comments(text: str) -> str:
    """Blank out HTML comments, keeping line numbers intact.

    A commented-out <script> does not load anything, so counting it would be a
    false positive — and the fragments carry explanatory comments that quote
    the tag they are warning about.
    """
    return COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)


def _dashboard_tags_by_file() -> list[str]:
    """Live (uncommented) dashboard.js script tags, as 'path:line' strings."""
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent.parent
    return [
        # as_posix() so the expected string below is stable on Windows too.
        f"{path.relative_to(root).as_posix()}:{number}"
        for path in sorted((root / "templates").rglob("*.html"))
        if path.suffix == ".html"
        for number, line in enumerate(
            _strip_comments(
                path.read_text(encoding="utf-8", errors="replace")
            ).splitlines(),
            1,
        )
        if TAG_RE.search(line)
    ]


def test_no_template_ships_a_redundant_dashboard_js_tag():
    """Source-level check that survives a fragment that fails to load in CI."""
    tags = _dashboard_tags_by_file()
    assert len(tags) == 1 and tags[0].startswith("templates/dashboard.html:"), (
        "dashboard.js must be loaded by templates/dashboard.html only; "
        f"found: {tags}"
    )


def test_comment_stripping_is_not_vacuous():
    """Guard the guard: comment stripping must not hide a real tag."""
    assert _strip_comments("<script src='/static/dashboard.js'></script>").count(
        "dashboard.js"
    ) == 1
    stripped = _strip_comments("a\n<!-- <script src='/static/dashboard.js'> -->\nb")
    assert "dashboard.js" not in stripped
    assert stripped.count("\n") == 2, "line numbering must survive stripping"
