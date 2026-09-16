"""
SOC with AI — Playwright E2E Test Fixtures

Provides:
- browser: shared Chromium browser instance
- page: fresh page per test
- live_server: starts FastAPI server on free port, yields URL
- auth_page: pre-authenticated page with session cookie
"""
import socket
import time
import subprocess
import sys
import os
import pytest
from pathlib import Path
from playwright.sync_api import sync_playwright, Browser, Page

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _find_free_port():
    """Find an available TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def browser():
    """Shared Chromium browser for all tests."""
    pw = sync_playwright().start()
    browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
    yield browser
    browser.close()
    pw.stop()


@pytest.fixture(scope="session")
def live_server():
    """Start FastAPI server on a free port, yield the base URL."""
    port = _find_free_port()
    # Log alongside pytest's own cache: ignored by git, easy to find on failure.
    log_file = PROJECT_ROOT / ".pytest_cache" / "e2e-server.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)

    proc = subprocess.Popen(
        [
            sys.executable, "-m", "uvicorn",
            "src.api.routes:app",
            "--host", "127.0.0.1",
            "--port", str(port),
        ],
        cwd=str(PROJECT_ROOT),
        stdout=open(log_file, "w"),
        stderr=subprocess.STDOUT,
    )

    base_url = f"http://127.0.0.1:{port}"

    # Wait for server to be ready
    for _ in range(30):
        try:
            import urllib.request
            urllib.request.urlopen(f"{base_url}/api/health", timeout=2)
            break
        except Exception:
            time.sleep(0.5)
    else:
        proc.kill()
        raise RuntimeError(f"Server failed to start on port {port}")

    yield base_url

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


@pytest.fixture
def page(browser, live_server) -> Page:
    """Fresh page for each test."""
    context = browser.new_context(viewport={"width": 1280, "height": 720})
    pg = context.new_page()
    pg.goto(f"{live_server}/login")
    yield pg
    context.close()


@pytest.fixture
def auth_page(browser, live_server) -> Page:
    """Pre-authenticated page with session cookie."""
    context = browser.new_context(viewport={"width": 1280, "height": 720})
    pg = context.new_page()

    # Login
    pg.goto(f"{live_server}/login")
    # Set localStorage BEFORE dashboard loads to prevent auto-load
    pg.evaluate("localStorage.setItem('soc-visited', '1')")
    pg.fill("#username", "admin")
    pg.fill("#password", "admin123")
    pg.click("#login-btn")
    pg.wait_for_url("**/", timeout=10000)

    yield pg
    context.close()
