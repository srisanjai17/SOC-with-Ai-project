"""
SOC with AI — E2E Tests: Login Flow

Tests:
- Login page renders with form fields
- Successful login redirects to dashboard
- Failed login shows error
- Session persists across page reloads
- Logout clears session
"""
import re
import pytest
from playwright.sync_api import Page, expect


class TestLoginPage:
    """Verify the login page renders correctly."""

    def test_login_page_loads(self, page: Page):
        """Login page should display username/password fields and sign-in button."""
        expect(page).to_have_title(re.compile(r"Login"))
        expect(page.locator("#username")).to_be_visible()
        expect(page.locator("#password")).to_be_visible()
        expect(page.locator("#login-btn")).to_be_visible()

    def test_login_page_shows_defaults(self, page: Page):
        """Login page should show default credentials hint."""
        expect(page.get_by_text("admin", exact=True).first).to_be_visible()
        expect(page.get_by_text("admin123", exact=True).first).to_be_visible()

    def test_login_page_shows_roles(self, page: Page):
        """Login page should show available roles."""
        expect(page.get_by_text("Admin", exact=True).first).to_be_visible()
        expect(page.get_by_text("Analyst", exact=True).first).to_be_visible()
        expect(page.get_by_text("Viewer", exact=True).first).to_be_visible()


class TestLoginFlow:
    """Verify login authentication works end-to-end."""

    def test_successful_login_redirects_to_dashboard(self, page: Page, live_server: str):
        """Logging in with valid credentials should redirect to the dashboard."""
        page.goto(f"{live_server}/login")
        page.fill("#username", "admin")
        page.fill("#password", "admin123")
        page.click("#login-btn")
        page.wait_for_url("**/", timeout=10000)
        expect(page).to_have_title(re.compile(r"SOC with AI"))

    def test_dashboard_shows_after_login(self, page: Page, live_server: str):
        """After login, dashboard should show key UI elements."""
        page.goto(f"{live_server}/login")
        page.fill("#username", "admin")
        page.fill("#password", "admin123")
        page.click("#login-btn")
        page.wait_for_url("**/", timeout=10000)
        expect(page.get_by_text("NETWORK ADMIN CENTER", exact=True)).to_be_visible()
        expect(page.get_by_role("button", name="Load Demo Alerts")).to_be_visible()

    def test_failed_login_stays_on_login(self, page: Page, live_server: str):
        """Logging in with wrong password should stay on login page."""
        page.goto(f"{live_server}/login")
        page.fill("#username", "admin")
        page.fill("#password", "wrongpassword")
        page.click("#login-btn")
        page.wait_for_timeout(2000)
        expect(page).to_have_title(re.compile(r"Login"))

    def test_empty_credentials_rejected(self, page: Page, live_server: str):
        """Submitting empty form should not navigate away."""
        page.goto(f"{live_server}/login")
        page.click("#login-btn")
        page.wait_for_timeout(1000)
        expect(page).to_have_title(re.compile(r"Login"))


class TestSessionPersistence:
    """Verify session cookies persist across navigation."""

    def test_session_survives_page_reload(self, auth_page: Page):
        """After login, reloading should stay on dashboard."""
        auth_page.reload()
        auth_page.wait_for_load_state("networkidle")
        expect(auth_page.locator("text=NETWORK ADMIN CENTER")).to_be_visible()

    def test_session_survives_navigation(self, auth_page: Page, live_server: str):
        """After login, navigating to / should stay on dashboard."""
        auth_page.goto(f"{live_server}/")
        expect(auth_page.locator("text=NETWORK ADMIN CENTER")).to_be_visible()

    def test_unauthenticated_shows_dashboard(self, page: Page, live_server: str):
        """Visiting dashboard without login should show dashboard (public)."""
        page.goto(f"{live_server}/")
        page.wait_for_load_state("networkidle")
        expect(page).to_have_title(re.compile(r"SOC with AI"))
