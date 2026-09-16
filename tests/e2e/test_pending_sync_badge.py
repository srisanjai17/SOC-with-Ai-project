"""
SOC with AI — E2E Tests: Pending Sync Badge

Verifies the small nav badge that counts queued offline actions (feedback
verdicts + block/quarantine/unblock) and clears as they are delivered.

The count is the sum of two stores:
  1. The page-level localStorage outbox (`soc_feedback_outbox`).
  2. The service worker's Cache outbox (`soc-feedback-outbox-v1`).

The badge must be hidden when nothing is pending, show the combined count
otherwise, and clear once the outbox is flushed on reconnect.

Usage:
    python -m pytest tests/e2e/test_pending_sync_badge.py -v
"""
import pytest
from playwright.sync_api import Page, expect

SW_OUTBOX_CACHE = "soc-feedback-outbox-v1"


def _badge(page: Page):
    return page.locator("#pending-sync-badge")


def _count(page: Page) -> str:
    return page.locator("#pending-sync-count").text_content()


def _seed_local(page: Page, n: int):
    """Seed n items into the page-level localStorage outbox."""
    page.evaluate(
        """(n) => {
            const items = [];
            for (let i = 0; i < n; i++) {
                items.push({
                    url: '/api/feedback/standalone',
                    body: { alert_id: 'badge-seed-' + i, is_true_positive: true,
                            analyst_id: 'e2e', note: 'badge', composite_score: 5.0 },
                    ts: Date.now()
                });
            }
            localStorage.setItem('soc_feedback_outbox', JSON.stringify(items));
        }""",
        n,
    )


def _seed_sw_cache(page: Page, n: int):
    """Seed n entries directly into the service worker's Cache outbox."""
    page.evaluate(
        """async ({ cacheName, n }) => {
            const cache = await caches.open(cacheName);
            for (let i = 0; i < n; i++) {
                await cache.put('/__soc_queue/badge-' + i, new Response(JSON.stringify({
                    url: '/api/feedback/standalone',
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ alert_id: 'badge-sw-' + i, is_true_positive: true,
                                           analyst_id: 'e2e', note: 'badge', composite_score: 5.0 }),
                    queuedAt: Date.now()
                }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
            }
        }""",
        {"cacheName": SW_OUTBOX_CACHE, "n": n},
    )


def _clear_stores(page: Page):
    page.evaluate(
        """async () => {
            try { localStorage.removeItem('soc_feedback_outbox'); } catch (e) {}
            try {
                const cache = await caches.open('soc-feedback-outbox-v1');
                const keys = await cache.keys();
                await Promise.all(keys.map(k => cache.delete(k)));
            } catch (e) {}
        }"""
    )


class TestPendingSyncBadge:
    """The nav badge reflects the combined queued-action count."""

    def test_hidden_when_nothing_queued(self, auth_page: Page):
        """With empty stores the badge must be hidden."""
        _clear_stores(auth_page)
        auth_page.evaluate("updatePendingSyncBadge()")
        expect(_badge(auth_page)).to_be_hidden()
        assert _count(auth_page) == "0"

    def test_counts_local_outbox_and_clears_on_flush(self, auth_page: Page):
        """Seeded outbox items show in the badge and clear after delivery."""
        _clear_stores(auth_page)
        _seed_local(auth_page, 2)
        auth_page.evaluate("updatePendingSyncBadge()")
        expect(_badge(auth_page)).to_be_visible()
        assert _count(auth_page) == "2"
        auth_page.wait_for_timeout(300)  # let the async SW-cache read settle

        # Flush: go offline then online to fire the page 'online' handler.
        auth_page.context.set_offline(True)
        auth_page.wait_for_timeout(300)
        auth_page.context.set_offline(False)

        for _ in range(40):  # up to ~20s for the outbox flush + delivery
            auth_page.wait_for_timeout(500)
            auth_page.evaluate("updatePendingSyncBadge()")
            if _count(auth_page) == "0":
                break

        assert _count(auth_page) == "0", "badge did not clear after flush"
        expect(_badge(auth_page)).to_be_hidden()

    def test_counts_sw_cache_outbox(self, auth_page: Page):
        """Entries in the SW Cache outbox count toward the badge too."""
        _clear_stores(auth_page)
        _seed_sw_cache(auth_page, 3)
        auth_page.evaluate("updatePendingSyncBadge()")
        auth_page.wait_for_timeout(300)  # await the async SW-cache read
        assert _count(auth_page) == "3"
        expect(_badge(auth_page)).to_be_visible()
        _clear_stores(auth_page)
        auth_page.evaluate("updatePendingSyncBadge()")
        auth_page.wait_for_timeout(300)
        expect(_badge(auth_page)).to_be_hidden()

    def test_combined_count_from_both_stores(self, auth_page: Page):
        """Local outbox + SW cache counts are summed."""
        _clear_stores(auth_page)
        _seed_local(auth_page, 2)
        _seed_sw_cache(auth_page, 3)
        auth_page.evaluate("updatePendingSyncBadge()")
        auth_page.wait_for_timeout(300)  # await the async SW-cache read
        assert _count(auth_page) == "5"