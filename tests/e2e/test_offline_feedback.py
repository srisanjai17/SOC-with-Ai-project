"""
SOC with AI — E2E Tests: Offline Feedback Background Sync

Verifies that analyst feedback submitted while offline is not lost:

- Service-worker path: the SW intercepts the POST, answers HTTP 202
  {queued_offline:true}, and replays it via the background 'sync' event.
- Fallback path (no SW control): the page queues the payload to the
  localStorage outbox and flushes it on the browser's 'online' event.

Either path must end with the feedback reaching the server after the
connection returns.
"""
import time
import pytest
from playwright.sync_api import Page, expect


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


class TestOfflineFeedbackSync:
    """Feedback submitted offline must reach the server once online."""

    def _load_demo_alerts(self, page: Page):
        page.get_by_role("button", name="Load Demo Alerts").click()
        page.wait_for_selector(".fb-btn.tp", timeout=15000)

    def test_offline_feedback_queued_then_delivered(self, auth_page: Page):
        """Submit feedback offline; verify it is queued and later delivered."""
        self._load_demo_alerts(auth_page)
        baseline = _feedback_total(auth_page)
        assert baseline >= 0, "feedback metrics endpoint unreachable"

        # Go offline and mark the first alert as True Positive. Use a
        # programmatic click: alert cards may be collapsed/overlaid, which is
        # irrelevant to the queueing behavior under test.
        auth_page.context.set_offline(True)
        tp_btn = auth_page.locator(".fb-btn.tp").first
        tp_btn.evaluate("el => el.click()")
        auth_page.wait_for_timeout(800)

        # It must not be lost: either the SW queued it (button -> Queued) or
        # the page outbox holds it (no SW control).
        outbox_len = auth_page.evaluate(
            """() => {
                try {
                    return JSON.parse(localStorage.getItem('soc_feedback_outbox') || '[]').length;
                } catch (e) { return 0; }
            }"""
        )
        button_text = (tp_btn.text_content() or "").strip()
        assert outbox_len >= 1 or button_text == "Queued", (
            f"feedback lost offline: outbox={outbox_len}, button='{button_text}'"
        )

        # Back online: either flush path must deliver to the server
        auth_page.context.set_offline(False)

        delivered = False
        for _ in range(30):  # up to ~15s for background sync to fire
            auth_page.wait_for_timeout(500)
            remaining = auth_page.evaluate(
                """() => {
                    try {
                        return JSON.parse(localStorage.getItem('soc_feedback_outbox') || '[]').length;
                    } catch (e) { return 0; }
                }"""
            )
            if _feedback_total(auth_page) > baseline:
                delivered = True
                break
            if remaining == 0 and _feedback_total(auth_page) > baseline:
                delivered = True
                break

        assert delivered, "queued feedback was never delivered to the server"

    def test_outbox_flush_on_online(self, auth_page: Page):
        """The localStorage outbox is drained when the browser comes online."""
        # Seed the outbox directly (as if submitted while offline, no SW)
        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([{
                    url: '/api/feedback/standalone',
                    body: { alert_id: 'e2e-offline-flush', is_true_positive: true,
                            analyst_id: 'analyst', note: 'e2e', composite_score: 5.0 },
                    ts: Date.now()
                }]));
            }"""
        )

        baseline = _feedback_total(auth_page)
        auth_page.context.set_offline(True)
        auth_page.wait_for_timeout(300)
        auth_page.context.set_offline(False)  # fires the 'online' event

        # Outbox should empty as the flush posts the queued feedback
        emptied = False
        for _ in range(20):
            auth_page.wait_for_timeout(400)
            remaining = auth_page.evaluate(
                """() => JSON.parse(localStorage.getItem('soc_feedback_outbox') || '[]').length"""
            )
            if remaining == 0:
                emptied = True
                break

        assert emptied, "outbox was not flushed after reconnecting"
        # The delivered feedback should be reflected server-side (allow sync lag)
        for _ in range(20):
            if _feedback_total(auth_page) > baseline:
                return
            auth_page.wait_for_timeout(500)
        pytest.fail("seeded outbox item never reached the server")

    def test_service_worker_registered_with_sync(self, auth_page: Page):
        """The service worker must expose the background-sync feedback queue."""
        auth_page.wait_for_timeout(800)
        reg = auth_page.evaluate(
            """async () => {
                if (!('serviceWorker' in navigator)) return null;
                const reg = await navigator.serviceWorker.getRegistration();
                return reg ? { scope: reg.scope } : null;
            }"""
        )
        assert reg is not None, "service worker not registered on the dashboard"

        sw_source = auth_page.evaluate(
            """async () => {
                const r = await fetch('/sw.js');
                return r.ok ? await r.text() : '';
            }"""
        )
        assert "soc-feedback-sync" in sw_source, "sync tag missing from sw.js"
        assert "sync" in sw_source and "FEEDBACK_OUTBOX" in sw_source
        assert "addEventListener('sync'" in sw_source, "sync handler missing from sw.js"
