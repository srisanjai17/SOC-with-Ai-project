"""
SOC with AI — E2E Tests: PWA Installability

Verifies the dashboard qualifies as an installable PWA:

- The manifest link is present and the manifest is served with JSON content.
- The manifest carries the required install fields (name, start_url/scope/id,
  display: standalone) and icons with distinct any/maskable purposes.
- Every declared icon is served as a PNG whose *actual* pixel dimensions match
  the declared sizes (Chrome refuses installs when they do not).
- Chromium's Page.getAppManifest reports no manifest errors.
"""
import json
import pytest
from playwright.sync_api import Browser


class TestPWAInstallability:
    def test_manifest_is_served_and_linked(self, browser: Browser, live_server: str):
        page = browser.new_page()
        try:
            page.goto(live_server + "/", wait_until="load")
            href = page.eval_on_selector(
                'link[rel="manifest"]', "el => el.getAttribute('href')"
            )
            assert href, "no <link rel=manifest> in dashboard head"
            assert href.startswith("/static/manifest.json"), f"unexpected href: {href}"

            resp = page.request.get(live_server + href)
            assert resp.ok, f"manifest not served: {resp.status}"
            assert "json" in (resp.headers.get("content-type") or ""), \
                f"manifest content-type: {resp.headers.get('content-type')}"
            manifest = resp.json()
            assert manifest.get("name") and manifest.get("short_name")
        finally:
            page.close()

    def test_manifest_required_fields(self, browser: Browser, live_server: str):
        page = browser.new_page()
        try:
            page.goto(live_server + "/", wait_until="load")
            manifest = page.evaluate(
                "async () => (await (await fetch('/static/manifest.json')).json())"
            )
            assert manifest["start_url"] == "/"
            assert manifest["scope"] == "/"
            assert manifest["id"] == "/"
            assert manifest["display"] == "standalone"
            assert isinstance(manifest.get("theme_color"), str)
            assert isinstance(manifest.get("background_color"), str)

            icons = manifest.get("icons", [])
            purposes = {i.get("purpose") for i in icons}
            assert "any" in purposes, "missing any-purpose icon"
            assert "maskable" in purposes, "missing maskable icon (needed on Android)"
            assert len(icons) >= 3
        finally:
            page.close()

    def test_declared_icons_exist_at_real_sizes(self, browser: Browser, live_server: str):
        page = browser.new_page()
        try:
            page.goto(live_server + "/", wait_until="load")
            manifest = page.evaluate(
                "async () => (await (await fetch('/static/manifest.json')).json())"
            )
            for icon in manifest.get("icons", []):
                size = int(icon["sizes"].split("x")[0])
                url = live_server + icon["src"]
                resp = page.request.get(url)
                assert resp.ok, f"icon missing: {icon['src']} ({resp.status})"
                assert resp.headers.get("content-type", "").startswith("image/png")

                # Decode the fetched PNG and compare its real dimensions
                dims = page.evaluate(
                    """async (u) => {
                        const blob = await (await fetch(u)).blob();
                        const bmp = await createImageBitmap(blob);
                        const d = { w: bmp.width, h: bmp.height };
                        bmp.close();
                        return d;
                    }""",
                    url,
                )
                assert dims == {"w": size, "h": size}, (
                    f"icon {icon['src']} declares {size}x{size} "
                    f"but is actually {dims['w']}x{dims['h']}"
                )
        finally:
            page.close()

    def test_chromium_reports_no_manifest_errors(self, browser: Browser, live_server: str):
        page = browser.new_page()
        try:
            page.goto(live_server + "/", wait_until="load")
            try:
                cdp = page.context.new_cdp_session(page)
                result = cdp.send("Page.getAppManifest")
            except Exception:
                pytest.skip("CDP Page.getAppManifest not available")
            errors = [e for e in (result.get("errors") or []) if e.get("message")]
            assert not errors, f"PWA manifest errors: {errors}"
            assert result.get("url", "").endswith("/static/manifest.json")
        finally:
            page.close()
