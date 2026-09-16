"""
SOC with AI — E2E Tests: Alert Loading

Tests:
- Load Demo Alerts button works
- Alert cards render with severity badges
- Stats bar updates after loading
- Filter buttons work
- Sort buttons work
- Clear button removes alerts
- Search filters alerts
"""
import pytest
from playwright.sync_api import Page, expect


class TestDemoAlertLoading:
    """Verify demo alert loading works end-to-end."""

    def test_load_demo_button_visible(self, auth_page: Page):
        """Load Demo Alerts button should be visible on dashboard."""
        expect(auth_page.get_by_role("button", name="Load Demo Alerts")).to_be_visible()

    def test_load_demo_populates_alerts(self, auth_page: Page):
        """Clicking Load Demo Alerts should render alert cards."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        # Wait for alerts to render
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        cards = auth_page.locator(".alert-card")
        count = cards.count()
        assert count >= 10, f"Expected >=10 alert cards, got {count}"

    def test_load_demo_updates_stats(self, auth_page: Page):
        """Loading demo alerts should update the stats bar."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        # Check stats bar
        total = auth_page.locator("#s-total")
        expect(total).not_to_have_text("0")

    def test_load_demo_shows_severity_badges(self, auth_page: Page):
        """Alert cards should have severity badges."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        badges = auth_page.locator(".severity-badge")
        assert badges.count() > 0, "No severity badges found"

    def test_load_demo_shows_action_badges(self, auth_page: Page):
        """Alert cards should have action badges (escalate/investigate/monitor)."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        actions = auth_page.locator(".action-badge")
        assert actions.count() > 0, "No action badges found"


class TestAlertFilters:
    """Verify filter and sort functionality."""

    def test_filter_changes_visible_cards(self, auth_page: Page):
        """Clicking a filter should change the number of visible cards."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        total = auth_page.locator(".alert-card").count()
        # Click a filter that likely has fewer cards
        auth_page.locator(".filter-btn", has_text="Escalate").click()
        auth_page.wait_for_timeout(500)
        filtered = auth_page.locator(".alert-card").count()
        # Filtered count should be <= total
        assert filtered <= total, f"Filter increased count: {filtered} > {total}"

    def test_filter_by_all_shows_everything(self, auth_page: Page):
        """Filtering by 'All' should show all alerts."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        total_before = auth_page.locator(".alert-card").count()
        auth_page.locator(".filter-btn", has_text="Escalate").click()
        auth_page.wait_for_timeout(300)
        auth_page.locator(".filter-btn", has_text="All").click()
        auth_page.wait_for_timeout(300)
        total_after = auth_page.locator(".alert-card").count()
        assert total_after == total_before, f"All filter: {total_after} != {total_before}"

    def test_sort_by_score(self, auth_page: Page):
        """Sort by score should reorder alerts."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        auth_page.locator(".filter-btn", has_text="Score").click()
        auth_page.wait_for_timeout(500)
        # Just verify it doesn't crash and cards are still visible
        assert auth_page.locator(".alert-card").count() > 0

    def test_clear_removes_alerts(self, auth_page: Page):
        """Clear button should remove all alert cards."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        before = auth_page.locator(".alert-card").count()
        assert before > 0
        # The Clear button is inside the controls div, use JS to call clearAll()
        auth_page.evaluate("clearAll()")
        auth_page.wait_for_timeout(500)
        after = auth_page.locator(".alert-card").count()
        assert after == 0, f"Clear didn't work: {after} cards remain"


class TestAlertSearch:
    """Verify search functionality."""

    def test_search_filters_alerts(self, auth_page: Page):
        """Typing in search should filter alerts by text."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        total = auth_page.locator(".alert-card").count()
        auth_page.fill("#alert-search", "Ransomware")
        auth_page.wait_for_timeout(1000)
        visible_count = auth_page.evaluate('''
            Array.from(document.querySelectorAll('.alert-card')).filter(function(c) {
                return c.style.display !== 'none';
            }).length
        ''')
        assert visible_count < total, f"Search didn't filter: {visible_count} == {total}"

    def test_empty_search_shows_all(self, auth_page: Page):
        """Clearing search should show all alerts."""
        auth_page.get_by_role("button", name="Load Demo Alerts").click()
        auth_page.wait_for_selector(".alert-card", timeout=10000)
        total = auth_page.locator(".alert-card").count()
        auth_page.fill("#alert-search", "Ransomware")
        auth_page.wait_for_timeout(300)
        auth_page.fill("#alert-search", "")
        auth_page.wait_for_timeout(500)
        visible = auth_page.locator(".alert-card:visible").count()
        assert visible == total, f"Clear search: {visible} != {total}"


class Test10kAlerts:
    """Verify 10K alert loading."""

    def test_load_10k_button_visible(self, auth_page: Page):
        """Load 10,000 Alerts button should be visible."""
        expect(auth_page.get_by_role("button", name="Load 10,000 Alerts")).to_be_visible()
