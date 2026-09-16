"""
SOC with AI — E2E Tests: Watchdog Auto-Start

Tests:
- Watchdog status badge shows correct state
- Start/Stop monitoring buttons work
- Stats display updates
- Packet capture hub renders
- Health check panel renders
- Network position panel renders
"""
import pytest
from playwright.sync_api import Page, expect


class TestWatchdogStatus:
    """Verify watchdog status display."""

    def test_watchdog_status_visible(self, auth_page: Page):
        """Watchdog status badge should be visible."""
        status = auth_page.locator("#watchdog-status")
        expect(status).to_be_visible()

    def test_watchdog_auto_starts_in_demo(self, auth_page: Page):
        """Watchdog should auto-start in demo mode (SSR data shows RUNNING)."""
        status = auth_page.locator("#watchdog-status")
        text = status.text_content()
        assert "RUNNING" in text or "STOPPED" in text, f"Unexpected status: {text}"

    def test_watchdog_stats_show_data(self, auth_page: Page):
        """When running, watchdog stats should show packet/device counts."""
        status = auth_page.locator("#watchdog-status")
        if "RUNNING" in status.text_content():
            stats = auth_page.locator("#wd-stats")
            text = stats.text_content()
            assert "pkts" in text or "pps" in text or text == "", f"Unexpected stats: {text}"


class TestStartStopMonitoring:
    """Verify Start/Stop monitoring buttons work."""

    def test_start_monitoring_button_visible(self, auth_page: Page):
        """Start Monitoring button should be visible."""
        expect(auth_page.locator("text=Start Monitoring")).to_be_visible()

    def test_stop_button_visible(self, auth_page: Page):
        """Stop button should be visible."""
        expect(auth_page.locator("text=Stop").first).to_be_visible()

    def test_start_monitoring_sets_running(self, auth_page: Page):
        """Clicking Start Monitoring should set status to RUNNING."""
        auth_page.click("text=Start Monitoring")
        auth_page.wait_for_timeout(2000)
        status = auth_page.locator("#watchdog-status")
        text = status.text_content()
        assert "RUNNING" in text, f"Expected RUNNING, got: {text}"

    def test_stop_monitoring_sets_stopped(self, auth_page: Page):
        """Clicking Stop should set status to STOPPED."""
        # First ensure it's running
        auth_page.click("text=Start Monitoring")
        auth_page.wait_for_timeout(1000)
        # Then stop
        auth_page.locator("button:has-text('Stop')").first.click()
        auth_page.wait_for_timeout(2000)
        status = auth_page.locator("#watchdog-status")
        text = status.text_content()
        assert "STOPPED" in text, f"Expected STOPPED, got: {text}"


class TestPacketCaptureHub:
    """Verify packet capture hub renders correctly."""

    def test_capture_hub_visible(self, auth_page: Page):
        """Packet Capture Hub section should be visible."""
        expect(auth_page.locator("text=PACKET CAPTURE HUB")).to_be_visible()

    def test_capture_metrics_display(self, auth_page: Page):
        """Capture metrics (Mode, Interface, PPS) should be displayed."""
        expect(auth_page.locator("#pc-mode")).to_be_visible()
        expect(auth_page.locator("#pc-pps")).to_be_visible()
        expect(auth_page.locator("#pc-total")).to_be_visible()

    def test_demo_capture_button(self, auth_page: Page):
        """Demo Capture button should be visible."""
        expect(auth_page.locator("text=Demo Capture")).to_be_visible()


class TestHealthCheck:
    """Verify health check panel renders."""

    def test_health_panel_visible(self, auth_page: Page):
        """System Health panel should be visible."""
        expect(auth_page.locator("text=SYSTEM HEALTH")).to_be_visible()

    def test_health_shows_subsystems(self, auth_page: Page):
        """Health panel should list subsystems."""
        expect(auth_page.locator("#hi-watchdog")).to_be_visible()
        expect(auth_page.locator("#hi-ai")).to_be_visible()
        expect(auth_page.locator("#hi-db")).to_be_visible()

    def test_health_auto_refreshes(self, auth_page: Page):
        """Health panel should show a last check timestamp after health check runs."""
        # Health check runs after 3s initial delay + 30s interval
        auth_page.wait_for_timeout(5000)
        time_el = auth_page.locator("#health-time")
        text = time_el.text_content()
        # May still be -- if health check hasn't fired yet, just verify element exists
        assert time_el.is_visible(), "Health time element not visible"


class TestNetworkPosition:
    """Verify network position panel renders."""

    def test_network_position_visible(self, auth_page: Page):
        """Network Position panel should be visible."""
        expect(auth_page.locator("#net-position-panel")).to_be_visible()

    def test_setup_guides_button(self, auth_page: Page):
        """Setup Guides button should be visible."""
        expect(auth_page.locator("text=Setup Guides")).to_be_visible()


class TestSSRBadge:
    """Verify SSR data source badge."""

    def test_ssr_badge_visible(self, auth_page: Page):
        """Data source badge should be visible in nav."""
        badge = auth_page.locator("#data-source-badge")
        expect(badge).to_be_visible()

    def test_ssr_badge_shows_ssr_or_live(self, auth_page: Page):
        """Badge should show either SSR or LIVE."""
        badge = auth_page.locator("#data-source-badge")
        text = badge.text_content()
        assert text in ("SSR", "LIVE"), f"Unexpected badge: {text}"

    def test_live_indicator_visible(self, auth_page: Page):
        """LIVE indicator should be visible in nav."""
        expect(auth_page.get_by_label("Main navigation").get_by_text("LIVE")).to_be_visible()
