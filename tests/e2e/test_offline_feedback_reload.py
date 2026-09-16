"""
SOC with AI — E2E Test: Offline Feedback Survives Page Reload

Proves that feedback queued while offline is persisted across a full page
reload and still delivered once the browser reconnects.

Two persistence layers are exercised:
  1. localStorage outbox (fallback path when no service worker controls the
     page — the deterministic path).
  2. The feedback button's visual state (shows "Queued") which must restore
     after reload if the SW re-queued.

Both paths use the same mechanism: the page-level outbox in localStorage
which survives navigation and reload, and is flushed on the 'online' event.

Usage:
    python -m pytest tests/e2e/test_offline_feedback_reload.py -v
"""
import pytest
from playwright.sync_api import Page, expect


# ── Helpers ───────────────────────────────────────────────────────────

def _feedback_total(page: Page) -> int:
    """Return total_feedback reported by the metrics endpoint."""
    return page.evaluate(
        """async () => {
            try {
                const r = await fetch('/api/feedback-metrics');
                if (!r.ok) return -1;
                const d = await r.json();
                return (d && typeof d.total_feedback === 'number') ? d.total_feedback : -1;
            } catch (e) { return -1; }
        }"""
    )


def _outbox_len(page: Page) -> int:
    """Return the number of items in the localStorage feedback outbox."""
    return page.evaluate(
        """() => {
            try {
                return JSON.parse(localStorage.getItem('soc_feedback_outbox') || '[]').length;
            } catch (e) { return 0; }
        }"""
    )


def _outbox_items(page: Page):
    """Return the full outbox contents for inspection."""
    return page.evaluate(
        """() => {
            try {
                return JSON.parse(localStorage.getItem('soc_feedback_outbox') || '[]');
            } catch (e) { return []; }
        }"""
    )


def _load_demo_alerts(page: Page):
    """Click Load Demo Alerts and wait for feedback buttons to appear."""
    page.get_by_role("button", name="Load Demo Alerts").click()
    page.wait_for_selector(".fb-btn.tp", timeout=15000)


def _wait_for_sw_active(page: Page):
    """Wait for the service worker to take control of the page."""
    page.wait_for_function(
        "() => navigator.serviceWorker && navigator.serviceWorker.controller",
        timeout=8000,
    )


# ── Tests ─────────────────────────────────────────────────────────────

class TestOfflineFeedbackSurvivesReload:
    """Queued offline feedback must persist across a full page reload."""

    def test_outbox_survives_reload_and_flushes_on_reconnect(self, auth_page: Page):
        """
        Scenario:
          1. Seed the localStorage outbox with 3 feedback items.
          2. Reload the page (full navigation).
          3. Verify the outbox still has 3 items after reload.
          4. Go online and wait for the outbox to flush.
          5. Verify all items were delivered to the server.
        """
        _wait_for_sw_active(auth_page)

        # Step 1: Seed the outbox
        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([
                    { url: '/api/feedback/standalone',
                      body: { alert_id: 'reload-test-1', is_true_positive: true,
                              analyst_id: 'e2e', note: 'survive-reload-1', composite_score: 7.0 },
                      ts: Date.now() - 3000 },
                    { url: '/api/feedback/standalone',
                      body: { alert_id: 'reload-test-2', is_true_positive: false,
                              analyst_id: 'e2e', note: 'survive-reload-2', composite_score: 4.0 },
                      ts: Date.now() - 2000 },
                    { url: '/api/feedback/standalone',
                      body: { alert_id: 'reload-test-3', is_true_positive: true,
                              analyst_id: 'e2e', note: 'survive-reload-3', composite_score: 8.5 },
                      ts: Date.now() - 1000 },
                ]));
            }"""
        )
        assert _outbox_len(auth_page) == 3

        baseline = _feedback_total(auth_page)
        assert baseline >= 0, "feedback metrics endpoint unreachable"

        # Step 2: Go offline, then reload
        auth_page.context.set_offline(True)
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(500)

        # Step 3: Verify outbox survives the reload
        remaining = _outbox_len(auth_page)
        assert remaining == 3, (
            f"outbox lost items after reload: expected 3, got {remaining}"
        )

        # Verify the items themselves survived (not just the count)
        items = _outbox_items(auth_page)
        alert_ids = [item["body"]["alert_id"] for item in items]
        assert "reload-test-1" in alert_ids
        assert "reload-test-2" in alert_ids
        assert "reload-test-3" in alert_ids

        # Step 4: Go back online and flush
        auth_page.context.set_offline(False)

        delivered = False
        for _ in range(40):
            auth_page.wait_for_timeout(500)
            if _feedback_total(auth_page) > baseline:
                delivered = True
                break

        assert delivered, (
            "queued feedback was never delivered after reload + reconnect"
        )

        # Verify all 3 were delivered (not just one)
        final_total = _feedback_total(auth_page)
        assert final_total >= baseline + 3, (
            f"expected at least 3 delivered, got {final_total - baseline}"
        )

        # Outbox should be drained
        assert _outbox_len(auth_page) == 0, (
            "outbox was not flushed after delivery"
        )

    def test_multiple_reloads_preserve_outbox(self, auth_page: Page):
        """
        Scenario:
          1. Seed outbox with 2 items.
          2. Reload twice (still offline both times).
          3. Verify outbox still has 2 items.
          4. Go online and verify delivery.
        """
        _wait_for_sw_active(auth_page)

        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([
                    { url: '/api/feedback/standalone',
                      body: { alert_id: 'multi-reload-a', is_true_positive: true,
                              analyst_id: 'e2e', note: 'multi', composite_score: 6.0 },
                      ts: Date.now() },
                    { url: '/api/feedback/standalone',
                      body: { alert_id: 'multi-reload-b', is_true_positive: false,
                              analyst_id: 'e2e', note: 'multi', composite_score: 3.0 },
                      ts: Date.now() },
                ]));
            }"""
        )
        baseline = _feedback_total(auth_page)

        auth_page.context.set_offline(True)

        # Reload #1
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(300)
        assert _outbox_len(auth_page) == 2

        # Reload #2
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(300)
        assert _outbox_len(auth_page) == 2

        # Come online and deliver
        auth_page.context.set_offline(False)
        for _ in range(40):
            auth_page.wait_for_timeout(500)
            if _outbox_len(auth_page) == 0:
                break

        assert _outbox_len(auth_page) == 0, "outbox not flushed after double-reload"
        for _ in range(20):
            if _feedback_total(auth_page) >= baseline + 2:
                return
            auth_page.wait_for_timeout(500)
        pytest.fail("double-reload queued feedback never reached the server")

    def test_ui_feedback_survives_reload_while_offline(self, auth_page: Page):
        """
        Scenario:
          1. Load demo alerts.
          2. Go offline.
          3. Submit feedback via the UI button (it should get queued).
          4. Reload the page (still offline).
          5. Verify the outbox has the queued item after reload.
          6. Come online and verify delivery.
        """
        _wait_for_sw_active(auth_page)

        _load_demo_alerts(auth_page)
        baseline = _feedback_total(auth_page)

        auth_page.context.set_offline(True)

        # Click the first "True Positive" button
        tp_btn = auth_page.locator(".fb-btn.tp").first
        tp_btn.evaluate("el => el.click()")
        auth_page.wait_for_timeout(1000)

        # Verify it was queued (either via SW 202 or outbox)
        outbox_after = _outbox_len(auth_page)
        button_text = (tp_btn.text_content() or "").strip()
        assert outbox_after >= 1 or button_text == "Queued", (
            f"feedback not queued offline: outbox={outbox_after}, btn='{button_text}'"
        )

        # Reload while still offline
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(500)

        # Outbox should survive the reload
        remaining = _outbox_len(auth_page)
        assert remaining >= 1, (
            f"queued feedback lost after reload: outbox={remaining}"
        )

        # Come online and wait for delivery
        auth_page.context.set_offline(False)
        for _ in range(40):
            auth_page.wait_for_timeout(500)
            if _feedback_total(auth_page) > baseline:
                break

        assert _feedback_total(auth_page) > baseline, (
            "UI-submitted offline feedback not delivered after reload + reconnect"
        )

    def test_outbox_item_bodies_preserved_across_reload(self, auth_page: Page):
        """
        Verify that the full payload (url, body, ts) is preserved,
        not just the count. A corrupted body would cause the server
        to reject the replayed request.
        """
        _wait_for_sw_active(auth_page)

        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([{
                    url: '/api/feedback/standalone',
                    body: { alert_id: 'integrity-check', is_true_positive: true,
                            analyst_id: 'e2e', note: 'integrity',
                            composite_score: 9.0 },
                    ts: 1234567890
                }]));
            }"""
        )

        # Reload offline
        auth_page.context.set_offline(True)
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(300)

        items = _outbox_items(auth_page)
        assert len(items) == 1
        item = items[0]
        assert item["url"] == "/api/feedback/standalone"
        assert item["body"]["alert_id"] == "integrity-check"
        assert item["body"]["is_true_positive"] is True
        assert item["body"]["composite_score"] == 9.0
        assert item["ts"] == 1234567890

    def test_feedback_metrics_increment_after_reload_delivery(self, auth_page: Page):
        """
        The server-side feedback counter must increase by exactly the
        number of queued items after they are delivered post-reload.
        """
        _wait_for_sw_active(auth_page)

        _load_demo_alerts(auth_page)
        baseline = _feedback_total(auth_page)

        # Queue 2 items while offline
        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([
                    { url: '/api/feedback/standalone',
                      body: { alert_id: 'metrics-count-a', is_true_positive: true,
                              analyst_id: 'e2e', note: 'count', composite_score: 5.0 },
                      ts: Date.now() },
                    { url: '/api/feedback/standalone',
                      body: { alert_id: 'metrics-count-b', is_true_positive: false,
                              analyst_id: 'e2e', note: 'count', composite_score: 3.0 },
                      ts: Date.now() },
                ]));
            }"""
        )

        auth_page.context.set_offline(True)
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(300)
        assert _outbox_len(auth_page) == 2

        # Come online
        auth_page.context.set_offline(False)
        for _ in range(40):
            auth_page.wait_for_timeout(500)
            if _feedback_total(auth_page) >= baseline + 2:
                break

        final = _feedback_total(auth_page)
        assert final == baseline + 2, (
            f"expected exactly +2 after reload delivery, got +{final - baseline}"
        )
