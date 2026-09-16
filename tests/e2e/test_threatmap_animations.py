"""
SOC with AI - E2E Tests: Threat Map Attack Lines & Severity Colors

Verifies the REAL dashboard (Chromium + live server), not a shim:
  - attack lines render one <g data-sev=...> per attack with the palette
    stroke color and width
  - .attack-line-animated paths carry the live CSS animations
    (attackDash / attackLineGlow / attackLineColor)
  - each line has an animateMotion particle + fade, and src/dst pulses
  - legend lists severities in SEV_ORDER with palette dot colors
  - clicking a legend row hides that severity's lines; clicking again shows

Targets the LIVE renderer, which is static/modules/core.js. An older
static/modules/threatmap.js implements a second, near-identical map renderer
that nothing loads; it carries its own palette and is deliberately not the
subject here. The palette below is core.js's SEV_PALETTE, which is also what
the static legend in templates/fragments/threat-map.html ships.

Determinism: the dashboard's WebSocket/engine pushes threat_map_update
events in the background, so each test injects payloads and reads back the
DOM inside ONE atomic page.evaluate (no awaits in between) - a WS update
can never interleave mid-assertion.

Run:  python -m pytest tests/e2e/test_threatmap_animations.py -q
"""
import pytest
from playwright.sync_api import Page

SEV_COLORS = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#3b82f6", "info": "#22c55e"}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

# src/dst lat/lon - all nonzero so a route can never be mistaken for the 0,0
# null island, and distinct per attack so nothing coalesces into one line.
def _attack(sev, src_lat, src_lon, dst_lat, dst_lon):
    return {
        "severity": sev,
        "src_lat": src_lat, "src_lon": src_lon,
        "dst_lat": dst_lat, "dst_lon": dst_lon,
        "src_country": "US", "dst_country": "GB",
        "timestamp": int(__import__("time").time()),
    }


def _sample_attacks():
    """One attack per severity, plus a duplicate critical (legend count 2)."""
    return [
        _attack("critical", 39.9, 116.4, 51.5, -0.1),   # CN -> UK
        _attack("critical", 35.7, 139.7, 40.7, -74.0),   # JP -> US
        _attack("high", 55.8, 37.6, 48.9, 2.3),          # RU -> FR
        _attack("medium", 23.1, 113.3, 30.0, 31.2),      # CN -> EG
        _attack("low", 37.6, 127.0, 28.6, 77.2),         # KR -> IN
        _attack("info", 28.6, 77.2, 13.8, 100.5),        # IN -> TH
    ]


def _points():
    return [
        {"severity": "high", "lat": 35.7, "lon": 139.7, "count": 12, "src_country": "JP"},
        {"severity": "info", "lat": 1.4, "lon": 103.8, "count": 3, "src_country": "SG"},
    ]


def _load_threat_map(page: Page):
    """Scroll the lazy threat-map section into view and wait until the
    fragment's SVG + core.js map renderer are live in the page."""
    page.locator("#lazy-threat-map").scroll_into_view_if_needed()
    page.wait_for_selector("#attack-lines", timeout=15000)
    # Function expressions, not bare strings. Playwright answers a bare
    # expression string with eval(), and the dashboard's CSP is
    # script-src 'self' 'unsafe-inline' (no 'unsafe-eval'), so a bare string
    # raises EvalError instead of polling. The function form is not eval'd.
    # Guarded by test_wait_for_function_csp.py.
    page.wait_for_function(
        "() => typeof window._threatMapUpdate === 'function'", timeout=15000
    )
    page.wait_for_function(
        "() => typeof window._scheduleMapRender === 'function'", timeout=5000
    )


# Script: schedule a render (rAF-ticked, updates map + legend from the
# cached snapshot) then read the DOM back, all inside one evaluate.
def _render_and_snapshot(attacks, points):
    import json
    return """(async () => {
      const attacks = __ATTACKS__;
      const points = __POINTS__;
      window._scheduleMapRender(attacks, points, null);
      await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
      // Only attack groups carry an animated <path>; threat-dot groups are
      // circles, so snapshot lines via the animated path (g[data-sev] alone
      // would mix dots into the count).
      const paths = [...document.querySelectorAll('#attack-lines path.attack-line-animated')];
      const lines = paths.map(path => {
        const g = path.closest('g[data-sev]');
        const motion = g.querySelector('animateMotion');
        const anims = [...g.querySelectorAll('animate')];
        return {
          sev: g.getAttribute('data-sev'),
          stroke: path.getAttribute('stroke'),
          strokeWidth: path.getAttribute('stroke-width'),
          dash: path.getAttribute('stroke-dasharray'),
          animated: path.classList.contains('attack-line-animated'),
          motionDur: motion && motion.getAttribute('dur'),
          motionRepeat: motion && motion.getAttribute('repeatCount'),
          motionBegin: motion && motion.getAttribute('begin'),
          animCount: anims.length,
          computedAnim: getComputedStyle(path).animationName,
        };
      });
      const legendRows = [...document.querySelectorAll('#map-legend [data-sev]')].map(r => ({
        sev: r.getAttribute('data-sev'),
        hidden: r.classList.contains('legend-hidden'),
        style: (r.querySelector('.map-legend-dot') || {}).getAttribute ? r.querySelector('.map-legend-dot').getAttribute('style') : '',
      }));
      return {
        groupCount: lines.length,
        lines,
        legendRows,
        legendText: (document.getElementById('map-legend') || {}).innerText || '',
      };
    })()""".replace("__ATTACKS__", json.dumps(attacks)).replace("__POINTS__", json.dumps(points))


class TestAttackLineRendering:
    def test_all_severities_render_colored_attack_lines(self, auth_page: Page):
        _load_threat_map(auth_page)
        snap = auth_page.evaluate(_render_and_snapshot(_sample_attacks(), _points()))

        assert snap["groupCount"] == len(_sample_attacks()), "one group per attack"
        by_sev = {}
        for ln in snap["lines"]:
            by_sev.setdefault(ln["sev"], []).append(ln)
        for sev in SEV_ORDER:
            assert sev in by_sev, f"missing rendered severity {sev}"
            for ln in by_sev[sev]:
                assert ln["stroke"] == SEV_COLORS[sev], f"{sev} stroke color {ln['stroke']}"
        # severity colors are distinct
        strokes = {ln["stroke"] for ln in snap["lines"]}
        assert len(strokes) == len(SEV_COLORS)

    def test_lines_are_animated_dashed_paths_with_particle_motion(self, auth_page: Page):
        _load_threat_map(auth_page)
        snap = auth_page.evaluate(_render_and_snapshot(_sample_attacks(), []))

        for ln in snap["lines"]:
            assert ln["animated"], f"{ln['sev']} line lacks attack-line-animated class"
            assert ln["dash"] == "6 4", f"{ln['sev']} dasharray {ln['dash']}"
            assert ln["computedAnim"] and "attackDash" in ln["computedAnim"], \
                f"{ln['sev']} CSS animation missing attackDash: {ln['computedAnim']}"
            assert "attackLineColor" in ln["computedAnim"], \
                f"{ln['sev']} CSS animation missing attackLineColor: {ln['computedAnim']}"
            assert "attackLineGlow" in ln["computedAnim"], \
                f"{ln['sev']} CSS animation missing attackLineGlow: {ln['computedAnim']}"
            # particle travels the line indefinitely; fade + pulses add animates
            assert ln["motionDur"] and float(ln["motionDur"].rstrip("s")) >= 2, \
                f"{ln['sev']} particle dur {ln['motionDur']}"
            assert ln["motionRepeat"] == "indefinite", f"{ln['sev']} particle repeat"
            assert ln["motionBegin"].endswith("s"), f"{ln['sev']} particle begin"
            assert ln["animCount"] >= 3, f"{ln['sev']} expected fade + src/dst pulse animates, got {ln['animCount']}"

    def test_severity_widths_scale(self, auth_page: Page):
        _load_threat_map(auth_page)
        # one attack per severity so widths are directly comparable
        solo = [_attack(s, 40 + i, 10 + i, 50 + i, -10 - i) for i, s in enumerate(SEV_ORDER)]
        snap = auth_page.evaluate(_render_and_snapshot(solo, []))
        widths = {ln["sev"]: float(ln["strokeWidth"]) for ln in snap["lines"]}
        assert widths["critical"] > widths["high"] > widths["medium"] > widths["low"] > widths["info"]


class TestLegend:
    def test_legend_lists_severities_with_palette_colors_and_counts(self, auth_page: Page):
        _load_threat_map(auth_page)
        attacks = _sample_attacks()
        snap = auth_page.evaluate(_render_and_snapshot(attacks, _points()))

        sevs_in_legend = [r["sev"] for r in snap["legendRows"]]
        # rows appear in SEV_ORDER
        ordered = [s for s in SEV_ORDER if s in sevs_in_legend]
        assert ordered == sevs_in_legend, f"legend order wrong: {sevs_in_legend}"
        for row in snap["legendRows"]:
            assert SEV_COLORS[row["sev"]] in row["style"], f"{row['sev']} dot color missing in {row['style']}"
        assert "Total attacks" in snap["legendText"]
        assert str(len(attacks)) in snap["legendText"], "total count in footer"

    def test_clicking_legend_row_hides_that_severity_and_toggle_restores(self, auth_page: Page):
        _load_threat_map(auth_page)
        attacks = _sample_attacks()
        # schedule, click the critical legend row, click again - all inside
        # one atomic evaluate so background WS updates can't interleave.
        result = auth_page.evaluate("""(async () => {
          window._scheduleMapRender(__ATTACKS__, [], null);
          await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
          // Critical attack groups = animated-path groups, excluding dots.
          const critGroups = () => [...document.querySelectorAll('#attack-lines g[data-sev="critical"]')]
            .filter(g => g.querySelector('path.attack-line-animated')).length;
          const before = critGroups();
          document.querySelector('#map-legend [data-sev="critical"]').click();
          const rowAfter1 = document.querySelector('#map-legend [data-sev="critical"]');
          const hiddenClass = rowAfter1 && rowAfter1.classList.contains('legend-hidden');
          const hiddenCount = critGroups();
          const highCount = document.querySelectorAll('#attack-lines g[data-sev="high"] path.attack-line-animated').length;
          document.querySelector('#map-legend [data-sev="critical"]').click();
          const rowAfter2 = document.querySelector('#map-legend [data-sev="critical"]');
          const restoredClass = rowAfter2 && rowAfter2.classList.contains('legend-hidden');
          const restoredCount = critGroups();
          return { before, hiddenClass, hiddenCount, highCount, restoredClass, restoredCount };
        })()""".replace("__ATTACKS__", __import__("json").dumps(attacks)))

        assert result["before"] >= 2, f"expected >=2 critical lines, got {result['before']}"
        assert result["hiddenClass"], "legend row should gain legend-hidden after click"
        assert result["hiddenCount"] == 0, f"critical lines should hide, got {result['hiddenCount']}"
        assert result["highCount"] >= 1, "other severities must stay visible"
        assert not result["restoredClass"], "second click should remove legend-hidden"
        assert result["restoredCount"] == result["before"], "critical lines restored after toggle"
