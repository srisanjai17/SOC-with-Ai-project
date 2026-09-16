"""
SOC with AI — E2E Tests: Offline Queue Retry with Exponential Backoff

Verifies that queued offline actions retry with per-item exponential
backoff: a transient failure (network error / 5xx) keeps the item queued
with a growing `attempts`/`nextAttemptAt` instead of dropping it or
hammering the server, and a flush inside the backoff window does not
re-attempt. The 5s sweep then delivers the item once connectivity works.

The page's `window.fetch` is stubbed inside the page so the behavior is
deterministic regardless of service-worker timing: the page outbox flush
uses the global `fetch`, so replacing it with a failing/succeeding stub
exercises the real `flushFeedbackOutbox` + backoff + sweep path.

Usage:
    python -m pytest tests/e2e/test_offline_retry_backoff.py -v
"""
import time
import pytest
from playwright.sync_api import Page


def _outbox(page: Page):
    return page.evaluate(
        """() => {
            try {
                return JSON.parse(localStorage.getItem('soc_feedback_outbox') || '[]');
            } catch (e) { return []; }
        }"""
    )


def _stub_fetch(page: Page, mode: str):
    """Replace window.fetch with a stub. mode: 'fail' rejects, 'ok' resolves.

    Only the queued action's own POST is counted: the dashboard's background
    polling also calls fetch, so the counter is scoped to the outbox flush by
    matching the queued endpoint.
    """
    page.evaluate(
        """(mode) => {
            window.__fetchCalls = 0;
            const real = window.fetch;
            window.fetch = function(url) {
                const isFlush = typeof url === 'string'
                    && url.indexOf('/api/feedback/standalone') !== -1;
                if (isFlush) window.__fetchCalls += 1;
                if (mode === 'fail') {
                    return Promise.reject(new TypeError('Failed to fetch'));
                }
                return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) });
            };
            // restore the original next time 'ok' succeeds... keep a handle
            window.__restoreFetch = function() { window.fetch = real; };
        }""",
        mode,
    )


def _fetch_calls(page: Page) -> int:
    return page.evaluate("() => window.__fetchCalls || 0")


class TestOfflineRetryBackoff:
    """Transient failures must back off per item and eventually deliver."""

    def test_transient_failure_backs_off_then_delivers(self, auth_page: Page):
        _stub_fetch(auth_page, "fail")

        # Seed one queued action with a clean retry slate.
        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([{
                    url: '/api/feedback/standalone',
                    body: { alert_id: 'backoff-e2e', is_true_positive: true,
                            analyst_id: 'e2e', note: 'backoff', composite_score: 5.0 },
                    ts: Date.now(),
                    attempts: 0,
                    nextAttemptAt: 0
                }]));
            }"""
        )

        # First flush hits the network failure: item must stay queued with
        # bumped attempts and a future backoff window.
        auth_page.evaluate("flushFeedbackOutbox()")
        auth_page.wait_for_timeout(600)
        items = _outbox(auth_page)
        assert len(items) == 1, "transient failure must not drop the item"
        assert items[0]["attempts"] >= 1, "attempts must bump on transient failure"
        assert items[0]["nextAttemptAt"] > time.time() * 1000, (
            "nextAttemptAt must be in the future (backoff window)"
        )
        assert _fetch_calls(auth_page) == 1, "flush must attempt exactly once"
        attempts_after_first = items[0]["attempts"]

        # A flush INSIDE the backoff window must skip the item: no new fetch,
        # attempts unchanged.
        auth_page.evaluate("flushFeedbackOutbox()")
        auth_page.wait_for_timeout(600)
        items = _outbox(auth_page)
        assert len(items) == 1
        assert items[0]["attempts"] == attempts_after_first, (
            "flush inside the backoff window must not re-attempt"
        )
        assert _fetch_calls(auth_page) == 1, (
            "backing-off item must not hammer the server"
        )

        # Connectivity restored: the 5s sweep delivers the item and drains
        # the outbox.
        _stub_fetch(auth_page, "ok")
        delivered = False
        for _ in range(30):  # up to ~15s for the sweep + flush
            auth_page.wait_for_timeout(500)
            if not _outbox(auth_page):
                delivered = True
                break
        assert delivered, "queued action never delivered after backoff"
        assert _fetch_calls(auth_page) >= 1, "delivery must go through the outbox flush"

    def test_queue_code_has_backoff_metadata(self, auth_page: Page):
        """Both queue implementations expose the backoff fields in code."""
        sw_source = auth_page.evaluate(
            """async () => {
                const r = await fetch('/sw.js');
                return r.ok ? await r.text() : '';
            }"""
        )
        assert "nextAttemptAt" in sw_source
        assert "RETRY_BASE_MS" in sw_source
        assert "scheduleRetrySweep" in sw_source
        assert "backoffDelay" in sw_source

        utils_source = auth_page.evaluate(
            """async () => {
                const r = await fetch('/static/modules/utils.js?v=dev');
                return r.ok ? await r.text() : '';
            }"""
        )
        assert "nextAttemptAt" in utils_source
        assert "scheduleOutboxSweep" in utils_source
        assert "backoffDelay" in utils_source