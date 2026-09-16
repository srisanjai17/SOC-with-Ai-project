/* SOC with AI - Attack-Rate Arrival Bucketing Unit Tests
 *
 * Loads the REAL static/modules/attackrate.js into a vm sandbox (same
 * convention as threatmap.test.mjs) and exercises the pure AttackRateWindow
 * that feeds the 60-second map sparkline:
 *
 *   - watermark  : re-delivered seconds are counted once, not twice
 *   - tolerance  : epoch-seconds and epoch-milliseconds land in the same bucket
 *   - rollover   : only the newest `windowSeconds` (60) are retained
 *
 * Run:  node --test tests/js/attackrate.test.mjs
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MODULE_PATH = path.resolve(__dirname, '../../static/modules/attackrate.js');
const CODE = readFileSync(MODULE_PATH, 'utf8');

function boot() {
  const window = {};
  const sandbox = { window, console };
  vm.createContext(sandbox);
  vm.runInContext(CODE, sandbox, { filename: 'attackrate.js' });
  return window.AttackRateWindow;
}

const AttackRateWindow = boot();
assert.equal(typeof AttackRateWindow, 'function', 'module must expose AttackRateWindow on window');

// Fixed epoch instants so seconds/ms variants are unambiguous.
const SEC = 1_700_000_000;           // 2023-11-14T22:13:20Z
const SEC_MS = SEC * 1000;           // same instant in milliseconds
const NEXT_SEC = SEC + 1;
const NEXT_SEC_MS = NEXT_SEC * 1000;

// ── seconds vs milliseconds tolerance ─────────────────────────────────────

test('toSeconds maps epoch-ms and epoch-s to the same instant', () => {
  assert.equal(AttackRateWindow.toSeconds(SEC), SEC);
  assert.equal(AttackRateWindow.toSeconds(SEC_MS), SEC);
  assert.equal(AttackRateWindow.toSeconds(String(SEC)), SEC, 'numeric string accepted');
});

test('ms and s timestamps of one instant share one bucket', () => {
  const w = new AttackRateWindow();
  w.push([SEC, SEC_MS]); // one batch, two arrivals, same instant
  assert.equal(w.total(), 2, 'both arrivals counted');
  const snap = w.snapshot();
  assert.equal(snap.length, 1, 'single second bucket');
  assert.equal(snap[0].second, SEC);
  assert.equal(snap[0].count, 2);
});

test('sub-second ms offsets still land in the same second bucket', () => {
  const w = new AttackRateWindow();
  w.push([SEC_MS, SEC_MS + 999, (SEC + 1) * 1000]); // x.000, x.999, next second
  const snap = w.snapshot();
  assert.equal(snap.length, 2);
  assert.equal(snap[0].second, SEC);
  assert.equal(snap[0].count, 2);
  assert.equal(snap[1].second, NEXT_SEC);
  assert.equal(snap[1].count, 1);
});

test('invalid timestamps are ignored, not thrown', () => {
  const w = new AttackRateWindow();
  w.record(NaN);
  w.record('not-a-time');
  assert.equal(w.total(), 0);
  assert.equal(w.snapshot().length, 0);
});

// ── watermark: re-delivery is counted once ────────────────────────────────

test('pushing the same seconds twice does not double count', () => {
  const w = new AttackRateWindow();
  // One WS push: 2 arrivals at SEC, 1 at NEXT_SEC
  w.push([SEC, SEC_MS, NEXT_SEC]);
  assert.equal(w.total(), 3);
  // Re-delivered push (e.g. reconnect replay of the same payload)
  w.push([SEC, SEC_MS, NEXT_SEC]);
  assert.equal(w.total(), 3, 'watermark must suppress re-delivered arrivals');
  const snap = w.snapshot();
  assert.equal(snap.length, 2);
  assert.equal(snap[0].count, 2, 'SEC bucket retains its original count');
  assert.equal(snap[1].count, 1, 'NEXT_SEC bucket retains its original count');
});

test('watermark advances only when genuinely newer arrivals arrive', () => {
  const w = new AttackRateWindow();
  w.push([SEC, NEXT_SEC]);
  assert.equal(w.watermark(), NEXT_SEC);
  w.push([SEC - 5, NEXT_SEC + 2]); // one stale, one fresh
  assert.equal(w.watermark(), NEXT_SEC + 2, 'watermark moved forward to newest');
  assert.equal(w.total(), 3, 'only the fresh arrival counted');
});

test('record() also honors the watermark across calls', () => {
  const w = new AttackRateWindow();
  w.record(SEC);
  w.record(SEC); // same second, duplicate re-delivery
  w.record(SEC_MS); // duplicate via ms spelling
  assert.equal(w.total(), 1, 'same second recorded once');
});

// ── 60-second rollover ────────────────────────────────────────────────────

test('window retains exactly the newest 60 seconds', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  const start = SEC - 119; // two full windows worth of seconds
  for (let i = 0; i < 120; i++) w.record(start + i);
  assert.equal(w.watermark(), start + 119);
  const snap = w.snapshot();
  assert.equal(snap.length, 60, 'older 60 buckets rolled off');
  assert.equal(snap[0].second, start + 60, 'oldest retained second');
  assert.equal(snap[snap.length - 1].second, start + 119);
  assert.equal(w.total(), 60, 'retained total reflects rollover');
});

test('rollover honors a custom window size', () => {
  const w = new AttackRateWindow({ windowSeconds: 5 });
  for (let i = 0; i < 8; i++) w.record(SEC + i);
  const snap = w.snapshot();
  assert.equal(snap.length, 5);
  assert.equal(snap[0].second, SEC + 3, 'oldest surviving second');
  assert.equal(snap[4].second, SEC + 7);
});

test('values() pads to a requested sparkline width with leading zeros', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.record(SEC);
  w.record(NEXT_SEC);
  const vals = w.values(60);
  assert.equal(vals.length, 60);
  assert.equal(vals[58], 1, 'oldest arrival sits 2 from the left edge');
  assert.equal(vals[59], 1, 'newest arrival at right edge');
  assert.equal(vals.reduce((a, b) => a + b, 0), 2);
});

test('stale arrivals older than the retained window never resurrect buckets', () => {
  const w = new AttackRateWindow({ windowSeconds: 10 });
  w.record(SEC);            // oldest, will roll off
  w.record(SEC + 9);        // newest of the current window
  assert.equal(w.snapshot().length, 2, 'two recorded seconds');
  w.record(SEC + 10);       // advances watermark -> SEC rolls off
  assert.equal(w.snapshot().length, 2);
  assert.equal(w.snapshot()[0].second, SEC + 9, 'oldest surviving second');
  w.record(SEC);            // stale re-delivery of a rolled-off second
  assert.equal(w.snapshot().length, 2, 'no bucket resurrected');
  assert.equal(w.snapshot()[0].second, SEC + 9);
  assert.equal(w.snapshot()[1].second, SEC + 10);
});

// ── clear & totals ────────────────────────────────────────────────────────

test('clear() resets buckets and watermark', () => {
  const w = new AttackRateWindow();
  w.record(SEC);
  assert.equal(w.watermark(), SEC);
  w.clear();
  assert.equal(w.total(), 0);
  assert.equal(w.watermark(), null);
  w.record(SEC_MS);
  assert.equal(w.total(), 1, 'usable again after clear');
});

// ── 60-second trailing average (the overlay "Attacks/s" readout) ─────────

test('averagePerSecond is 0 for a window with no arrivals', () => {
  const w = new AttackRateWindow();
  assert.equal(w.averagePerSecond(SEC), 0);
});

test('averagePerSecond reports the sustained rate, not the newest second', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  for (let i = 0; i < 30; i++) w.push([SEC + i, SEC + i]); // 2 arrivals/s for 30s
  assert.equal(w.averagePerSecond(SEC + 29), 2, '60 arrivals over 30 observed seconds');
});

test('a single burst is averaged over the span observed so far', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push(new Array(10).fill(SEC)); // 10 arrivals in one instant
  assert.equal(w.averagePerSecond(SEC), 10, 'span of 1s, not padded out to 60');
});

test('the rate decays while traffic is quiet, instead of freezing', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push(new Array(60).fill(SEC));
  const avg = w.averagePerSecond(SEC + 30); // 30s of silence
  assert.ok(Math.abs(avg - 60 / 31) < 1e-9, `expected 60/31, got ${avg}`);
});

test('arrivals older than the window drop out, so the rate reaches 0', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push(new Array(60).fill(SEC));
  assert.equal(w.averagePerSecond(SEC + 120), 0);
});

test('the divisor is capped at windowSeconds', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  for (let i = 0; i < 100; i++) w.record(SEC + i); // 1/s for 100 seconds
  assert.equal(w.averagePerSecond(SEC + 99), 1, 'still 1/s across the newest 60s');
});

test('averagePerSecond defaults to the wall clock and accepts epoch-ms', () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([nowSec * 1000, (nowSec - 1) * 1000]); // 2 arrivals across 2 seconds, in ms
  const avg = w.averagePerSecond();
  assert.ok(avg > 0 && avg <= 2, `expected a rate in (0, 2], got ${avg}`);
});

test('averagePerSecond is read-only', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([SEC, SEC, NEXT_SEC]);
  const before = w.snapshot();
  w.averagePerSecond(SEC + 5);
  assert.deepEqual(w.snapshot(), before, 'buckets untouched by the readout');
  assert.equal(w.total(), 3);
});

// ── slots(): the series the sparkline draws and the tooltip reads ─────────
// A hover tooltip indexes this array, so each slot must name the second whose
// count it carries. A slot/second mismatch made hovering a point drawn at the
// zero baseline report attacks from a neighbouring second.

test('slots() is empty until something has been recorded', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  assert.equal(w.slots(60).length, 0);
});

test('slots() is one entry per drawn point, left-aligned zeros', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([SEC, SEC, NEXT_SEC]);
  const slots = w.slots(60);
  assert.equal(slots.length, 60, 'matches the 60 points values(60) draws');
  assert.equal(slots.filter(s => s.count > 0).length, 2, 'two seconds carry traffic');
  assert.equal(slots.reduce((a, s) => a + s.count, 0), w.total(), 'counts sum to the window total');
});

test('gap-free traffic: slots() and values() agree, and the drawn count is the bucket count', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([SEC, SEC, NEXT_SEC, NEXT_SEC, NEXT_SEC]);
  const counts = w.slots(60).map(s => s.count);
  assert.deepEqual(counts, w.values(60), 'no gaps, so both series coincide');
  assert.equal(counts[counts.length - 1], 3, 'newest second drawn at the right edge');
});

test('a quiet second is a real gap, not a collapsed slot', () => {
  // Buckets at SEC and SEC+5 with nothing between. values() right-aligns them
  // (2 apart at the right edge); slots() must keep the 4 empty seconds between.
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([SEC, SEC, SEC + 5, SEC + 5, SEC + 5]);
  const slots = w.slots(60);
  const bySecond = new Map(slots.map(s => [s.second, s.count]));
  assert.equal(bySecond.get(SEC), 2);
  assert.equal(bySecond.get(SEC + 5), 3);
  for (let s = SEC + 1; s < SEC + 5; s++) {
    assert.equal(bySecond.get(s), 0, `second ${s} must be drawn as empty`);
  }
  assert.notDeepEqual(slots.map(s => s.count), w.values(60),
    'values() would have closed the gap; slots() keeps it');
});

test('slot seconds are contiguous, strictly increasing, and end at the watermark', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([SEC, NEXT_SEC]);
  const slots = w.slots(60);
  slots.forEach((s, j) => {
    if (j > 0) assert.equal(s.second, slots[j - 1].second + 1, 'no gaps in the second axis');
  });
  assert.equal(slots[slots.length - 1].second, w.watermark(), 'newest second sits at the right edge');
  assert.equal(slots[slots.length - 1].count, 1, 'newest arrival at the right edge');
  assert.equal(slots[slots.length - 2].second, NEXT_SEC - 1, 'seconds count back from the watermark');
  assert.equal(slots.length, 60, 'one slot per second in the window');
});

test('every non-zero slot agrees with the snapshot it came from', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([SEC, SEC, NEXT_SEC, SEC + 5, SEC + 5, SEC + 5]);
  const bySecond = new Map(w.snapshot().map(b => [b.second, b.count]));
  w.slots(60).forEach(s => {
    if (s.count > 0) assert.equal(bySecond.get(s.second), s.count, `slot ${s.second} count`);
  });
});

test('zero-filled slots carry count 0, so a hovered baseline point reports 0', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([SEC, NEXT_SEC]);
  const slots = w.slots(60);
  const zeros = slots.filter(s => s.count === 0);
  assert.equal(zeros.length, 58, 'unobserved seconds are drawn at the baseline');
  assert.ok(zeros.every(s => Number.isInteger(s.second)), 'and still name a real second');
});

test('slots() is read-only', () => {
  const w = new AttackRateWindow({ windowSeconds: 60 });
  w.push([SEC, NEXT_SEC]);
  const before = w.snapshot();
  w.slots(60);
  assert.deepEqual(w.snapshot(), before, 'buckets untouched by the readout');
});
