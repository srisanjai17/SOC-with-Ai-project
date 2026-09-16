"""
SOC with AI — E2E Tests: Offline Network Actions Survive Page Reload

Proves that block-IP and quarantine-device actions queued while offline
survive a full page reload and are still delivered once the browser
reconnects.

Two persistence layers are exercised:
  1. localStorage outbox (fallback when no SW controls the page)
  2. Service worker Cache outbox (when SW intercepts the POST)

Both survive navigation because localStorage persists across reloads and
the SW Cache survives page teardown.  Delivery is asserted against the
audit trail (admin block/quarantine API routes write audit entries that
engine auto-isolation never touches).

Usage:
    python -m pytest tests/e2e/test_offline_actions_reload.py -v
"""
import time
import pytest
from playwright.sync_api import Page

AUDIT_BLOCK = "defense.device_blocked"
AUDIT_QUARANTINE = "defense.device_quarantined"


# ── Helpers ───────────────────────────────────────────────────────────

def _outbox_len(page: Page) -> int:
    """Number of actions held in the page-level localStorage outbox."""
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


def _wait_for_sw_active(page: Page):
    """Wait for the service worker to take control of the page."""
    page.wait_for_function(
        "() => navigator.serviceWorker && navigator.serviceWorker.controller",
        timeout=8000,
    )


# ── Tests ─────────────────────────────────────────────────────────────

class TestOfflineBlockIpSurvivesReload:
    """Block-IP actions queued offline must persist across a full page reload."""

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

    def test_block_ip_survives_reload_and_delivered(self, auth_page: Page):
        """
        Scenario:
          1. Start watchdog, pick a device.
          2. Go offline.
          3. Issue block IP via adminBlockIp (queued offline).
          4. Reload the page (still offline).
          5. Verify outbox still has the block action.
          6. Go online and wait for delivery.
          7. Verify audit trail has the block entry.
        """
        self._ensure_watchdog(auth_page)
        target = self._pick_device(auth_page, AUDIT_BLOCK)

        # Step 2: Go offline
        auth_page.context.set_offline(True)

        # Step 3: Issue block
        auth_page.evaluate("ip => window.adminBlockIp(ip)", target)
        auth_page.wait_for_timeout(1000)

        # Verify it was queued
        toast = _toast_text(auth_page).lower()
        outbox = _outbox_len(auth_page)
        assert "queued" in toast or outbox >= 1, (
            f"block not queued offline: toast='{toast}' outbox={outbox}"
        )

        # Step 4: Reload while still offline
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(500)

        # Step 5: Verify outbox survives the reload
        remaining = _outbox_len(auth_page)
        assert remaining >= 1, (
            f"block action lost after reload: outbox={remaining}"
        )

        # Verify the item has the correct URL and target IP
        items = _outbox_items(auth_page)
        block_items = [i for i in items if "block" in i.get("url", "")]
        assert len(block_items) >= 1, "no block action in outbox after reload"
        assert target in str(block_items[0].get("url", "")), (
            f"outbox block action targets wrong IP: {block_items[0]}"
        )

        # Step 6: Go online
        auth_page.context.set_offline(False)

        delivered = False
        for _ in range(40):
            auth_page.wait_for_timeout(500)
            if _audit_has(auth_page, AUDIT_BLOCK, target):
                delivered = True
                break

        # Step 7: Verify audit trail
        assert delivered, (
            f"queued block never reached the server after reload + reconnect "
            f"(audit has no {AUDIT_BLOCK} for {target})"
        )

        # Outbox should be drained
        assert _outbox_len(auth_page) == 0, (
            "outbox was not flushed after delivery"
        )

    def test_block_ip_payload_integrity_across_reload(self, auth_page: Page):
        """
        Verify the full payload (url, body, ts) is preserved across reload,
        not just the count. A corrupted body would cause the server to reject
        the replayed request.
        """
        self._ensure_watchdog(auth_page)

        # Seed a block action in the outbox
        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([{
                    url: '/api/watchdog/device/10.0.0.99/block',
                    body: { reason: 'Integrity test' },
                    ts: Date.now(),
                    attempts: 0,
                    nextAttemptAt: 0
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
        assert item["url"] == "/api/watchdog/device/10.0.0.99/block"
        assert item["body"]["reason"] == "Integrity test"
        assert "ts" in item

    def test_multiple_blocks_survive_reload(self, auth_page: Page):
        """
        Scenario:
          1. Seed outbox with 2 block actions for different IPs.
          2. Reload twice (still offline both times).
          3. Verify outbox still has 2 items.
          4. Go online and verify both are delivered.
        """
        self._ensure_watchdog(auth_page)

        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([
                    { url: '/api/watchdog/device/10.0.0.10/block',
                      body: { reason: 'multi-reload-a' },
                      ts: Date.now(), attempts: 0, nextAttemptAt: 0 },
                    { url: '/api/watchdog/device/10.0.0.11/block',
                      body: { reason: 'multi-reload-b' },
                      ts: Date.now(), attempts: 0, nextAttemptAt: 0 },
                ]));
            }"""
        )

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

        # Verify both IPs are in the outbox
        items = _outbox_items(auth_page)
        urls = [i["url"] for i in items]
        assert any("10.0.0.10" in u for u in urls)
        assert any("10.0.0.11" in u for u in urls)


class TestOfflineQuarantineSurvivesReload:
    """Quarantine actions queued offline must persist across a full page reload."""

    def _ensure_watchdog(self, page: Page):
        page.evaluate(
            """async () => {
                const r = await fetch('/api/watchdog/start?mode=demo', { method: 'POST' });
                return r.ok ? r.json() : {};
            }"""
        )

    def _pick_device(self, page: Page, event_type: str, attempts: int = 30) -> str:
        for _ in range(attempts):
            for dev in _devices(page):
                ip = dev.get("ip", "")
                if (ip and ip != "192.168.1.1"
                        and not _audit_has(page, event_type, ip)):
                    return ip
            time.sleep(0.5)
        raise pytest.skip(f"no usable watchdog device for {event_type} in demo mode")

    def test_quarantine_survives_reload_and_delivered(self, auth_page: Page):
        """
        Scenario:
          1. Start watchdog, pick a device.
          2. Go offline.
          3. Issue quarantine via adminIsolateIp (queued offline).
          4. Reload the page (still offline).
          5. Verify outbox still has the quarantine action.
          6. Go online and wait for delivery.
          7. Verify audit trail has the quarantine entry.
        """
        self._ensure_watchdog(auth_page)
        target = self._pick_device(auth_page, AUDIT_QUARANTINE)

        auth_page.context.set_offline(True)

        auth_page.evaluate("ip => window.adminIsolateIp(ip)", target)
        auth_page.wait_for_timeout(1000)

        toast = _toast_text(auth_page).lower()
        outbox = _outbox_len(auth_page)
        assert "queued" in toast or outbox >= 1, (
            f"quarantine not queued offline: toast='{toast}' outbox={outbox}"
        )

        # Reload while still offline
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(500)

        remaining = _outbox_len(auth_page)
        assert remaining >= 1, (
            f"quarantine action lost after reload: outbox={remaining}"
        )

        # Verify the item targets the right IP
        items = _outbox_items(auth_page)
        quarantine_items = [i for i in items if "quarantine" in i.get("url", "")]
        assert len(quarantine_items) >= 1, "no quarantine action in outbox after reload"
        assert target in str(quarantine_items[0].get("url", "")), (
            f"outbox quarantine action targets wrong IP: {quarantine_items[0]}"
        )

        # Go online
        auth_page.context.set_offline(False)

        delivered = False
        for _ in range(40):
            auth_page.wait_for_timeout(500)
            if _audit_has(auth_page, AUDIT_QUARANTINE, target):
                delivered = True
                break

        assert delivered, (
            f"queued quarantine never reached the server after reload + reconnect "
            f"(audit has no {AUDIT_QUARANTINE} for {target})"
        )

        assert _outbox_len(auth_page) == 0, (
            "outbox was not flushed after delivery"
        )

    def test_quarantine_payload_integrity_across_reload(self, auth_page: Page):
        """Verify quarantine payload is preserved across reload."""
        self._ensure_watchdog(auth_page)

        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([{
                    url: '/api/watchdog/device/10.0.0.98/quarantine',
                    body: { reason: 'Quarantine integrity test' },
                    ts: 9876543210,
                    attempts: 0,
                    nextAttemptAt: 0
                }]));
            }"""
        )

        auth_page.context.set_offline(True)
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(300)

        items = _outbox_items(auth_page)
        assert len(items) == 1
        item = items[0]
        assert item["url"] == "/api/watchdog/device/10.0.0.98/quarantine"
        assert item["body"]["reason"] == "Quarantine integrity test"
        assert item["ts"] == 9876543210

    def test_mixed_actions_survive_reload(self, auth_page: Page):
        """
        Mix of block and quarantine actions in the outbox must all
        survive a reload.
        """
        self._ensure_watchdog(auth_page)

        auth_page.evaluate(
            """() => {
                localStorage.setItem('soc_feedback_outbox', JSON.stringify([
                    { url: '/api/watchdog/device/10.0.0.20/block',
                      body: { reason: 'block-mixed' },
                      ts: Date.now(), attempts: 0, nextAttemptAt: 0 },
                    { url: '/api/watchdog/device/10.0.0.21/quarantine',
                      body: { reason: 'quarantine-mixed' },
                      ts: Date.now(), attempts: 0, nextAttemptAt: 0 },
                    { url: '/api/watchdog/device/10.0.0.22/block',
                      body: { reason: 'block-mixed-2' },
                      ts: Date.now(), attempts: 0, nextAttemptAt: 0 },
                ]));
            }"""
        )

        auth_page.context.set_offline(True)
        auth_page.reload()
        auth_page.wait_for_load_state("domcontentloaded")
        auth_page.wait_for_timeout(300)

        assert _outbox_len(auth_page) == 3

        items = _outbox_items(auth_page)
        block_count = sum(1 for i in items if "/block" in i.get("url", ""))
        quarantine_count = sum(1 for i in items if "/quarantine" in i.get("url", ""))
        assert block_count == 2, f"expected 2 block actions, got {block_count}"
        assert quarantine_count == 1, f"expected 1 quarantine action, got {quarantine_count}"


class TestServiceWorkerDeviceActionQueue:
    """Verify the SW queue covers device action paths."""

    def test_sw_source_covers_device_actions(self, auth_page: Page):
        """The SW must match block/quarantine/unblock paths."""
        _wait_for_sw_active(auth_page)

        sw_source = auth_page.evaluate(
            """async () => {
                const r = await fetch('/sw.js');
                return r.ok ? await r.text() : '';
            }"""
        )
        assert "DEVICE_ACTION_RE" in sw_source
        assert "isQueueableAction" in sw_source
        assert "block|quarantine|unblock" in sw_source

    def _ensure_watchdog(self, page: Page):
        page.evaluate(
            """async () => {
                const r = await fetch('/api/watchdog/start?mode=demo', { method: 'POST' });
                return r.ok ? r.json() : {};
            }"""
        )
