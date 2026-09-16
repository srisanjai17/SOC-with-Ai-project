"""
SOC with AI — E2E Test: Attacks/s sparkline (60-second rate buckets)

Verifies the REAL dashboard (Chromium + live server), not a shim:
  - loading demo alerts drives the dashboard, and the threat-map legend then
    renders an Attacks/s sparkline per severity: <svg class="legend-spark">
    with a full 60-bucket <polyline>
  - those buckets are NONZERO — at least one sits above the zero baseline —
    and the row's 60s total agrees with the geometry

Why y = 20 is the zero baseline: core.js draws each bucket as

    y = H - pad - (v / max) * (H - 2 * pad),    H = 22, pad = 2

so a zero bucket lands on exactly y = 20.0 and any point above that line proves
a nonzero bucket. That scale is per-row (relative to that row's own max), so the
test only asks "is any bucket above the baseline", never a bucket's value.

Ordering note: the map starts polling ~2s after load and feeds the rate windows
from live heatmap points, so "all buckets are zero before the click" is racy and
is deliberately not asserted. The click is the analyst entry point; assertions
run on the state afterwards, and the pre-wait snapshot is reported on failure.

Run:  python -m pytest tests/e2e/test_attack_rate_sparkline.py -q
"""
import pytest
from playwright.sync_api import Page

# Legend palette owned by core.js (SEV_PALETTE)
SEV_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#3b82f6",
    "info": "#22c55e",
}
ZERO_BASELINE_Y = 20.0   # H(22) - pad(2) — a zero bucket renders exactly here
WINDOW_BUCKETS = 60      # one bucket per second across the 60s window
SPARKLINE_TIMEOUT_MS = 45_000

# Atomic read-back: one evaluate with no awaits, so a background poll/WS render
# can never interleave mid-snapshot.
SNAPSHOT_JS = r"""() => {
  const ZERO_Y = 20;
  return [...document.querySelectorAll('#map-legend .map-legend-item')].map(row => {
    const poly = row.querySelector('svg.legend-spark polyline');
    const pts = poly ? (poly.getAttribute('points') || '').trim().split(/\s+/).filter(Boolean) : [];
    const ys = pts.map(p => parseFloat(p.split(',')[1]));
    const countEl = row.querySelector('.map-legend-count');
    return {
      sev: row.getAttribute('data-sev'),
      hasSparkline: !!poly,
      stroke: poly ? poly.getAttribute('stroke') : null,
      buckets: pts.length,
      nonzeroBuckets: ys.filter(y => y < ZERO_Y - 0.05).length,
      peakY: ys.length ? Math.min(...ys) : null,
      total: countEl ? parseInt(countEl.textContent.trim(), 10) : null,
    };
  });
}"""

# Gate: at least one rendered sparkline has a bucket above the zero baseline.
NONZERO_BUCKET_JS = r"""() => {
  const ZERO_Y = 20;
  const polylines = [...document.querySelectorAll('#map-legend svg.legend-spark polyline')];
  return polylines.some(poly => {
    const ys = (poly.getAttribute('points') || '').trim().split(/\s+/).filter(Boolean)
      .map(p => parseFloat(p.split(',')[1]));
    return ys.some(y => y < ZERO_Y - 0.05);
  });
}"""


def _load_demo_alerts(page: Page) -> None:
    """Click Load Demo Alerts and wait for the triage results to render."""
    page.get_by_role("button", name="Load Demo Alerts").click()
    page.wait_for_selector(".alert-card", timeout=15000)


def _load_threat_map(page: Page) -> None:
    """Scroll the lazy threat-map section into view and wait for its SVG."""
    page.locator("#lazy-threat-map").scroll_into_view_if_needed()
    page.wait_for_selector("#attack-lines", timeout=15000)


def _sparkline_rows(page: Page):
    """Per-severity legend rows with their sparkline geometry."""
    return page.evaluate(SNAPSHOT_JS)


class TestAttacksPerSecondSparkline:
    """The legend sparklines that chart attacks/second over the last 60 seconds."""

    def test_sparkline_renders_a_full_60_bucket_window(self, auth_page: Page):
        _load_demo_alerts(auth_page)
        _load_threat_map(auth_page)
        auth_page.wait_for_function(NONZERO_BUCKET_JS, timeout=SPARKLINE_TIMEOUT_MS)

        rows = _sparkline_rows(auth_page)
        sparklines = [r for r in rows if r["hasSparkline"]]
        assert sparklines, f"legend rendered no Attacks/s sparkline: {rows}"

        for row in sparklines:
            assert row["buckets"] == WINDOW_BUCKETS, (
                f"{row['sev']} sparkline has {row['buckets']} buckets, "
                f"expected a full {WINDOW_BUCKETS}s window"
            )
            assert row["stroke"] == SEV_COLORS[row["sev"]], (
                f"{row['sev']} sparkline stroke {row['stroke']} "
                f"is not the legend palette color {SEV_COLORS[row['sev']]}"
            )

    def test_buckets_become_nonzero_after_loading_demo_alerts(self, auth_page: Page):
        _load_demo_alerts(auth_page)
        _load_threat_map(auth_page)

        before = _sparkline_rows(auth_page)
        try:
            auth_page.wait_for_function(NONZERO_BUCKET_JS, timeout=SPARKLINE_TIMEOUT_MS)
        except Exception as exc:
            pytest.fail(
                f"no Attacks/s sparkline gained a nonzero bucket within "
                f"{SPARKLINE_TIMEOUT_MS}ms of loading demo alerts; "
                f"legend before the wait: {before} ({exc})"
            )

        gaining = [
            r for r in _sparkline_rows(auth_page)
            if r["hasSparkline"] and r["nonzeroBuckets"] >= 1
        ]
        assert gaining, "no sparkline ended up with a nonzero bucket"

        for row in gaining:
            assert row["peakY"] < ZERO_BASELINE_Y, (
                f"{row['sev']} reports {row['nonzeroBuckets']} nonzero buckets but its "
                f"peak y={row['peakY']} never rises above the y={ZERO_BASELINE_Y} baseline"
            )
            # The 60s total is the sum of the buckets, so it can never be smaller
            # than the number of buckets that are nonzero.
            assert row["total"] >= row["nonzeroBuckets"], (
                f"{row['sev']} legend total {row['total']} < "
                f"{row['nonzeroBuckets']} nonzero buckets"
            )
