"""
SOC with AI — E2E Tests: Service Worker Caching

Verifies the service worker actually works as designed:

- Pre-caches the dashboard shell and core static assets (cache
  'soc-dashboard-v1') during install.
- Serves the cached dashboard and its versioned assets ('/static/...?v=')
  when the browser is offline — new deployments stay network-first online,
  so cache-busting versions keep working.
- Does NOT serve uncached resources (e.g. API calls) offline.

Requires a secure context (http://127.0.0.1 qualifies).
"""
import pytest
from playwright.sync_api import Page, Browser, expect

CACHE_NAME = "soc-dashboard-v1"


def _sw_controls(page: Page) -> bool:
    return page.evaluate(
        "!!(navigator.serviceWorker && navigator.serviceWorker.controller)"
    )


def _ensure_sw_controls(page: Page, tries: int = 6) -> None:
    """Reload until the SW claims the page, so its requests hit the fetch handler."""
    for _ in range(tries):
        if _sw_controls(page):
            return
        page.reload(wait_until="load")
        page.wait_for_timeout(700)
    raise AssertionError("Service worker never controlled the page")


def _cache_paths(page: Page, cache_name: str) -> list:
    return page.evaluate(
        """async (name) => {
            try {
                const cache = await caches.open(name);
                const requests = await cache.keys();
                return requests.map((r) => new URL(r.url).pathname);
            } catch (e) { return []; }
        }""",
        cache_name,
    )


class TestServiceWorkerCaching:
    """Cache population and offline serving behavior."""

    def _load_and_control(self, browser: Browser, base_url: str) -> tuple:
        context = browser.new_context(viewport={"width": 1280, "height": 720})
        page = context.new_page()
        page.goto(base_url + "/", wait_until="load")
        _ensure_sw_controls(page)
        # Reload once while controlled so versioned CSS/module responses are cached
        page.reload(wait_until="load")
        # Wait for the module loader to finish fetching the JS modules
        # Function expression: a bare string is eval()'d and the dashboard CSP
        # forbids 'unsafe-eval'. See test_wait_for_function_csp.py.
        page.wait_for_function("() => typeof loadDemo === 'function'", timeout=10000)
        return context, page

    def test_precaches_core_assets(self, browser: Browser, live_server: str):
        """Install should populate the cache with the dashboard shell and assets."""
        context, page = self._load_and_control(browser, live_server)
        try:
            paths = _cache_paths(page, CACHE_NAME)
            assert "/" in paths, f"dashboard shell not cached; got {paths}"
            assert "/static/dashboard.css" in paths, \
                f"dashboard.css not cached; got {paths}"
            assert "/static/modules/core.js" in paths, \
                f"core.js not cached; got {paths}"
        finally:
            context.close()

    def test_serves_cached_dashboard_offline(self, browser: Browser, live_server: str):
        """Going offline must still load the dashboard from the SW cache."""
        context, page = self._load_and_control(browser, live_server)
        try:
            # Verify the assets are cached before going offline
            paths = _cache_paths(page, CACHE_NAME)
            assert any(p == "/static/dashboard.css" for p in paths)
            assert any(p == "/static/modules/utils.js" for p in paths), \
                "utils.js not cached after controlled load"

            # Go offline and load the dashboard in a fresh tab
            context.set_offline(True)
            offline_page = context.new_page()
            offline_page.goto(live_server + "/", wait_until="load")

            # Dashboard shell renders from cache
            expect(offline_page).to_have_title("SOC with AI — Security Dashboard")
            expect(offline_page.locator("#watchdog-status")).to_be_attached()

            # Versioned static assets are served from cache (query ignored on match)
            served = offline_page.evaluate(
                """async () => {
                    const css = await fetch('/static/dashboard.css?v=999');
                    const js  = await fetch('/static/modules/core.js?v=999');
                    return { css: css.ok, js: js.ok };
                }"""
            )
            assert served == {"css": True, "js": True}, \
                f"cached assets not served offline: {served}"

            # Uncached API calls must NOT be served offline
            api_ok = offline_page.evaluate(
                """async () => {
                    try {
                        const r = await fetch('/api/health');
                        return r.ok;
                    } catch (e) { return false; }
                }"""
            )
            assert api_ok is False, "API call unexpectedly served while offline"
        finally:
            context.close()

    def test_new_version_fetched_online_not_stale(self, browser: Browser, live_server: str):
        """While online, a bumped version query must hit the network (not old cache)."""
        context, page = self._load_and_control(browser, live_server)
        try:
            fresh = page.evaluate(
                """async () => {
                    const r = await fetch('/static/dashboard.css?v=' + Date.now());
                    return { ok: r.ok, type: r.type, hasContent: (await r.text()).length > 0 };
                }"""
            )
            assert fresh["ok"] is True and fresh["hasContent"] is True, \
                f"versioned asset fetch failed online: {fresh}"
        finally:
            context.close()

    def test_navigation_fetches_fresh_shell_after_deploy(self, browser: Browser, live_server: str):
        """Online navigation must return the deployed shell, never the cached one."""
        context, page = self._load_and_control(browser, live_server)
        try:
            # Simulate a stale cached copy from a previous deployment
            page.evaluate(
                """async () => {
                    const cache = await caches.open('soc-dashboard-v1');
                    await cache.put(new Request(location.origin + '/'),
                        new Response('<html><head><title>STALE DEPLOY</title></head><body></body></html>',
                        { headers: { 'Content-Type': 'text/html' } }));
                }"""
            )
            # Reload while online: the SW must fetch fresh HTML, not the stale shell
            page.reload(wait_until="load")
            expect(page).to_have_title("SOC with AI — Security Dashboard")
            assert "STALE DEPLOY" not in page.content()
        finally:
            context.close()

    def test_versioned_asset_invalidated_after_deploy(self, browser: Browser, live_server: str):
        """A deploy's new versioned asset must replace (evict) the old cached copy."""
        context, page = self._load_and_control(browser, live_server)
        try:
            # Seed an old-version cached copy of the stylesheet
            page.evaluate(
                """async () => {
                    const cache = await caches.open('soc-dashboard-v1');
                    await cache.put(new Request(location.origin + '/static/dashboard.css?v=stale-000'),
                        new Response('STALE_CSS_BODY',
                        { headers: { 'Content-Type': 'text/css' } }));
                }"""
            )
            # Fetch the currently deployed version while online
            result = page.evaluate(
                """async () => {
                    const v = window.__APP_VERSION__ || '0';
                    const r = await fetch('/static/dashboard.css?v=' + v);
                    const body = await r.text();
                    const cache = await caches.open('soc-dashboard-v1');
                    const urls = (await cache.keys()).map((k) => k.url);
                    return {
                        ok: r.ok,
                        isFresh: body.indexOf('STALE_CSS_BODY') === -1 && body.length > 0,
                        staleEvicted: urls.every((u) => u.indexOf('v=stale-000') === -1),
                    };
                }"""
            )
            assert result["ok"] is True, "current-version asset fetch failed"
            assert result["isFresh"] is True, "served stale versioned asset after deploy"
            assert result["staleEvicted"] is True, \
                "superseded versioned copy was not evicted from the cache"
        finally:
            context.close()
