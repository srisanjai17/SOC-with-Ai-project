/* SOC with AI - SVG Sparkline Renderer Unit Tests
 *
 * Loads the REAL static/modules/sparkline.js into a vm sandbox (same
 * convention as attackrate.test.mjs / threatmap.test.mjs) and verifies the
 * pure polyline generator that draws the 60s attack-rate sparklines:
 *
 *   - empty input        : no points / no markup
 *   - scaling            : max -> top, zero -> baseline, proportional in between
 *   - geometry           : even x spread, single-value centering, custom W/H/pad
 *   - determinism        : fixed output, 1-decimal rounding
 *   - integration        : AttackRateWindow.values() output draws correctly
 *
 * Run:  node --test tests/js/sparkline.test.mjs
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MODULE_PATH = path.resolve(__dirname, '../../static/modules/sparkline.js');
const CODE = readFileSync(MODULE_PATH, 'utf8');

function boot(extraFiles = []) {
  const window = {};
  const sandbox = { window, console };
  vm.createContext(sandbox);
  for (const f of extraFiles) {
    const p = path.resolve(__dirname, '../../static/modules', f);
    vm.runInContext(readFileSync(p, 'utf8'), sandbox, { filename: f });
  }
  vm.runInContext(CODE, sandbox, { filename: 'sparkline.js' });
  return window;
}

const Sparkline = boot().Sparkline;
assert.equal(typeof Sparkline, 'object', 'module must expose Sparkline on window');
assert.equal(typeof Sparkline.points, 'function');
assert.equal(typeof Sparkline.polyline, 'function');

// Map overlay defaults (mirror of core.js legendSparkPath geometry).
const W = 90, H = 22, PAD = 2;
const BASELINE = H - PAD;               // y for zero
const TOP = H - PAD - (H - PAD * 2);    // y for the max value

/** Parse "x.x,y.y ..." into [[x, y], ...]. */
function xy(points) {
  return points.split(' ').map(p => p.split(',').map(Number));
}

// ── empty input ───────────────────────────────────────────────────────────

test('empty or null values produce no points', () => {
  assert.equal(Sparkline.points([]), '');
  assert.equal(Sparkline.points(null), '');
  assert.equal(Sparkline.points(undefined), '');
  assert.equal(Sparkline.polyline([]), '');
  assert.equal(Sparkline.polyline(null), '');
});

// ── scaling ───────────────────────────────────────────────────────────────

test('all-zero series sits on the baseline', () => {
  const pts = xy(Sparkline.points([0, 0, 0]));
  assert.equal(pts.length, 3);
  pts.forEach(p => assert.equal(p[1], BASELINE));
});

test('max value maps to the top, zero to the baseline', () => {
  const pts = xy(Sparkline.points([0, 10]));
  assert.equal(pts[0][1], BASELINE, 'zero at baseline');
  assert.equal(pts[1][1], TOP, 'max at top');
  assert.equal(pts[0][0], 0);
  assert.equal(pts[1][0], W);
});

test('intermediate values scale proportionally', () => {
  const pts = xy(Sparkline.points([2, 4])); // max=4 -> y(2) = 20 - (2/4)*18
  assert.equal(pts[0][1], 20 - (2 / 4) * (H - PAD * 2));
  assert.equal(pts[1][1], TOP);
});

test('single value renders one centered point scaled to the top', () => {
  const pts = xy(Sparkline.points([5]));
  assert.equal(pts.length, 1);
  assert.equal(pts[0][0], W / 2, 'centered horizontally');
  assert.equal(pts[0][1], TOP, 'max of one scaled to top');
});

// ── geometry ──────────────────────────────────────────────────────────────

test('x positions spread evenly across the width', () => {
  const pts = xy(Sparkline.points([1, 2, 3, 4]));
  assert.deepEqual(pts.map(p => p[0]), [0, 30, 60, 90]);
});

test('custom width/height/pad rescales the polyline', () => {
  const pts = xy(Sparkline.points([0, 8], { width: 100, height: 30, pad: 4 }));
  assert.equal(pts[0][0], 0);
  assert.equal(pts[1][0], 100);
  assert.equal(pts[0][1], 30 - 4, 'baseline at height - pad');
  assert.equal(pts[1][1], 30 - 4 - (30 - 4 * 2), 'top respects pad');
});

test('pad=0 is honored (not treated as missing)', () => {
  const pts = xy(Sparkline.points([0, 4], { pad: 0 }));
  assert.equal(pts[0][1], 22, 'baseline at full height');
  assert.equal(pts[1][1], 0, 'top at y=0');
});

// ── determinism / precision ───────────────────────────────────────────────

test('output is deterministic and rounded to 1 decimal', () => {
  assert.equal(Sparkline.points([1, 3, 7]), Sparkline.points([1, 3, 7]));
  assert.match(Sparkline.points([1, 3, 7]), /^\d+\.\d,\d+\.\d( \d+\.\d,\d+\.\d){2}$/);
});

test('sub-unit rates still resolve to finite coordinates', () => {
  const pts = xy(Sparkline.points([0.25, 1]));
  assert.ok(pts.every(p => Number.isFinite(p[0]) && Number.isFinite(p[1])));
  assert.equal(pts[1][1], TOP);
});

// ── polyline markup ───────────────────────────────────────────────────────

test('polyline() emits stroke-able markup with the given styling', () => {
  const html = Sparkline.polyline([1, 4, 2], { stroke: '#ef4444', strokeWidth: 2 });
  assert.match(html, /^<polyline /);
  assert.ok(html.includes('fill="none"'));
  assert.ok(html.includes('stroke="#ef4444"'));
  assert.ok(html.includes('stroke-width="2"'));
  const pts = html.match(/points="([^"]+)"/)[1];
  assert.equal(pts.split(' ').length, 3);
});

test('polyline() defaults the stroke when omitted', () => {
  const html = Sparkline.polyline([1]);
  assert.ok(html.includes('stroke="#ef4444"'));
  assert.ok(html.includes('stroke-width="1.5"'));
});

// ── integration with AttackRateWindow ─────────────────────────────────────

test('draws AttackRateWindow.values() output including zero padding', () => {
  const { Sparkline: S, AttackRateWindow } = boot(['attackrate.js']);
  const w = new AttackRateWindow({ windowSeconds: 60 });
  const SEC = 1_700_000_000;
  w.push([SEC, SEC, SEC + 1]); // 2 arrivals at SEC, 1 at SEC+1
  const vals = w.values(60);
  assert.equal(vals.length, 60);
  assert.equal(vals.reduce((a, b) => a + b, 0), 3);

  const pts = xy(S.points(vals));
  assert.equal(pts.length, 60, 'one coordinate per padded bucket');
  assert.equal(pts[0][1], BASELINE, 'leading zeros on the baseline');
  // snapshot() is ascending: count-2 (SEC) sits at 58, count-1 (SEC+1) newest at 59
  assert.equal(pts[58][1], TOP, 'count-2 older bucket at top');
  assert.equal(pts[59][1], 20 - (1 / 2) * (H - PAD * 2), 'count-1 newest bucket mid-height');
  assert.ok(pts[59][0] > pts[58][0], 'x increases left to right');
});