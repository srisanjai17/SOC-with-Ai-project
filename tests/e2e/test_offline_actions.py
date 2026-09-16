"""
SOC with AI — E2E Tests: Offline Network Actions (block / quarantine)

Extends the offline queue beyond analyst feedback to network response
actions: block IP and quarantine device. Verifies that an action issued
while offline is not lost and takes effect server-side once the connection
returns, through either delivery path:

- Service-worker path: the SW intercepts the POST, answers HTTP 202
  {queued_offline: true}, and replays it via the background 'sync' event.
- Fallback path (no SW control): the page queues the payload to the
  localStorage outbox and flushes it on the browser's 'online' event.

Delivery is asserted against the audit trail: the admin block/quarantine
API routes record DEVICE_BLOCKED / DEVICE_QUARANTINED entries with the
target IP, while the demo engine's auto-isolation never touches the audit
log — so an entry for our target proves our queued action reached the
server (the device's own `state` field is not a reliable signal, since
continued demo traffic can flip a blocked device back to `threat`).
"""
import time
import pytest
from playwright.sync_api import Page

AUDIT_BLOCK = "defense.device_blocked"
AUDIT_QUARANTINE = "defense.device_quarantined"


def _outbox_len(page: Page) -> int:
    """Number of actions held in the page-level localStorage outbox."""
    return page.evaluate(
        """() => {
            try {
                return JSON.parse(localStorage.getItem('soc_feedback_outbox') || '[]').length;
            } catch (e) { return 0; }
        }"""
    )


def _toast_text(page: Page) -> str:
    el = page.locator("#toast")
    try:
        return (el.text_content() or "").strip()
    except Exception:
        return ""


def _devices(page: Page):
    return page.evaluate(
        """async () => {
            const r = await fetch('/api/watchdog/devices');
            if (!r.ok) return [];
            const d = await r.json();
            return d.devices || [];
        }"""
    )


def _audit_has(page: Page, event_type: str, ip: str) -> bool:
    """True when the audit trail has our event for this IP (admin actions only)."""
    return page.evaluate(
        """async ({ event_type, ip }) => {
            const url = '/api/compliance/query?event_type=' + encodeURIComponent(event_type) + '&limit=100';
            const r = await fetch(url);
            if (!r.ok) return false;
            const d = await r.json();
            return (d.entries || []).some(e => (e.detail || {}).ip === ip);
        }""",
        {"event_type": event_type, "ip": ip},
    )


class TestOfflineNetworkActions:
    """Watchdog device actions issued offline must reach the server online."""

    def _ensure_watchdog(self, page: Page):
        """Start the watchdog in demo mode (idempotent)."""
        page.evaluate(
            """async () => {
                const r = await fetch('/api/watchdog/start?mode=demo', { method: 'POST' });
                return r.ok ? r.json() : {};
            }"""
        )

    def _pick_device(self, page: Page, event_type: str, attempts: int = 30) -> str:
        """Wait for a discoverable device with no prior audit entry of this action."""
        for _ in range(attempts):
            for dev in _devices(page):
                ip = dev.get("ip", "")
                if (ip and ip != "192.168.1.1"
                        and not _audit_has(page, event_type, ip)):
                    return ip
            time.sleep(0.5)
        raise pytest.skip(f"no usable watchdog device for {event_type} in demo mode")

    def test_block_ip_queued_offline_then_delivered(self, auth_page: Page):
        """Block IP while offline; verify the block lands once back online."""
        self._ensure_watchdog(auth_page)
        target = self._pick_device(auth_page, AUDIT_BLOCK)

        auth_page.context.set_offline(True)
        auth_page.evaluate("ip => window.adminBlockIp(ip)", target)
        auth_page.wait_for_timeout(800)

        # Must not be lost: either the SW queued it (toast shown) or the page
        # outbox holds it (no SW control).
        toast = _toast_text(auth_page).lower()
        outbox = _outbox_len(auth_page)
        assert "queued" in toast or outbox >= 1, (
            f"block lost offline: toast='{toast}' outbox={outbox}"
        )

        # Back online: either flush path must deliver the block.
        auth_page.context.set_offline(False)

        delivered = False
        for _ in range(40):  # up to ~20s for background sync / outbox flush
            auth_page.wait_for_timeout(500)
            if _audit_has(auth_page, AUDIT_BLOCK, target):
                delivered = True
                break
        assert delivered, f"queued block never reached the server (audit has no {AUDIT_BLOCK} for {target})"

    def test_quarantine_device_queued_offline_then_delivered(self, auth_page: Page):
        """Quarantine a device while offline; verify it lands once back online."""
        self._ensure_watchdog(auth_page)
        target = self._pick_device(auth_page, AUDIT_QUARANTINE)

        auth_page.context.set_offline(True)
        auth_page.evaluate("ip => window.adminIsolateIp(ip)", target)
        auth_page.wait_for_timeout(800)

        toast = _toast_text(auth_page).lower()
        outbox = _outbox_len(auth_page)
        assert "queued" in toast or outbox >= 1, (
            f"quarantine lost offline: toast='{toast}' outbox={outbox}"
        )

        auth_page.context.set_offline(False)

        delivered = False
        for _ in range(40):
            auth_page.wait_for_timeout(500)
            if _audit_has(auth_page, AUDIT_QUARANTINE, target):
                delivered = True
                break
        assert delivered, (
            f"queued quarantine never reached the server (audit has no {AUDIT_QUARANTINE} for {target})"
        )

    def test_service_worker_matches_device_actions(self, auth_page: Page):
        """The SW queue must cover watchdog device action paths by shape."""
        sw_source = auth_page.evaluate(
            """async () => {
                const r = await fetch('/sw.js');
                return r.ok ? await r.text() : '';
            }"""
        )
        assert "DEVICE_ACTION_RE" in sw_source
        assert "isQueueableAction" in sw_source
        assert "block|quarantine|unblock" in sw_source
        assert "queued_offline" in sw_source
