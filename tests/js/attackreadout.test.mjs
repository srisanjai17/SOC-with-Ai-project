/* SOC with AI — Map-overlay "Attacks/s" Readout Unit Tests
 *
 * Loads the REAL static/modules/attackreadout.js into a vm sandbox (same
 * convention as attackrate.test.mjs / sparkline.test.mjs) and drives the whole
 * points -> window -> #map-pps path against a STUBBED DOM element. That is the
 * wiring behind the overlay's "Attacks/s" stat, so a regression here (showing
 * the newest second instead of the trailing mean, counting non-suspicious
 * points, or dropping the element lookup) fails headlessly without a browser.
 *
 * The last few tests pin the live integration instead of the module: core.js
 * must feed/render through this module, load it, and the map fragment must
 * still provide the #map-pps target.
 *
 * Run:  node --test tests/js/attackreadout.test.mjs
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');
const MODULES = path.join(ROOT, 'static/modules');

function read(relPath) {
  return readFileSync(path.join(ROOT, relPath), 'utf8');
}

/** Evaluate real module files in a fresh sandbox; returns that sandbox's window. */
function boot(...files) {
  const window = {};
  const sandbox = { window, console };
  vm.createContext(sandbox);
  for (const file of files) {
    const code = readFileSync(path.join(MODULES, file), 'utf8');
    vm.runInContext(code, sandbox, { filename: file });
  }
  return window;
}

const RATE_MODULES = ['attackrate.js', 'attackreadout.js'];

/** The one DOM node the overlay readout writes to, as the map fragment defines it. */
function stubPps(textContent = '0') {
  const el = { tagName: 'SPAN', id: 'map-pps', textContent };
  const doc = {
    getElementById(id) { return id === 'map-pps' ? el : null; },
    createElement() { return { setAttribute() {}, appendChild() {} }; },
  };
  return { el, doc };
}

/** Map points take the shape the heatmap payload uses. */
function points(timestamps, opts = {}) {
  const suspicious = opts.suspicious !== false;
  return timestamps.map(timestamp => ({
    is_suspicious: suspicious,
    severity: opts.severity || 'high',
    timestamp,
  }));
}

const win = boot(...RATE_MODULES);
const { AttackRateWindow, AttackRateReadout } = win;
assert.equal(typeof AttackRateWindow, 'function', 'attackrate.js must load first');
assert.equal(typeof AttackRateReadout, 'function', 'module must expose AttackRateReadout on window');

// Fixed epoch instants, so the arithmetic in each expectation is unambiguous.
const SEC = 1_700_000_000;

// ── the display contract: a trailing mean, not the newest second ──────────

test('shows the trailing mean over the observed span, not the newest second', () => {
  const { el, doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  r.record(points(new Array(10).fill(SEC))); // burst: 10 attacks in one second
  r.record(points([SEC + 1]));               // then a quiet-ish second

  const shown = r.render(SEC + 1);
  assert.equal(shown, 5.5, '11 arrivals over the 2 seconds observed');
  assert.equal(el.textContent, '5.5');
  assert.notEqual(el.textContent, '1', 'must not report the newest second alone');
  assert.notEqual(el.textContent, '10', 'must not freeze at the burst peak');
});

test('a burst is spread over the span it has been observed for', () => {
  const { el, doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  r.record(points(new Array(10).fill(SEC)));

  assert.equal(r.render(SEC), 10, 'a single observed second is all there is to average over');
  assert.equal(el.textContent, '10.0');
  assert.equal(r.render(SEC + 9), 1, 'the same burst, now diluted across 10 seconds');
  assert.equal(el.textContent, '1.0', 'element tracks the most recent render');
});

test('the rate decays while traffic is quiet instead of freezing at the last burst', () => {
  const { el, doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  r.record(points(new Array(60).fill(SEC)));

  assert.equal(r.render(SEC + 30), 60 / 31, 'still counting, but divided by elapsed seconds');
  assert.equal(el.textContent, '1.9');
  assert.equal(r.render(SEC + 120), 0, 'arrivals older than the 60s window drop out');
  assert.equal(el.textContent, '0.0');
});

test('formats the readout to one decimal place', () => {
  const { el, doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  r.record(points([SEC]));
  assert.equal(r.render(SEC + 2), 1 / 3, '1 arrival over 3 observed seconds');
  assert.equal(el.textContent, '0.3');
});

test('an empty window reads 0.0 rather than a blank or stale value', () => {
  const { el, doc } = stubPps('99');
  const r = new AttackRateReadout({ document: doc });
  assert.equal(r.render(SEC), 0);
  assert.equal(el.textContent, '0.0', 'placeholder markup is replaced, not left behind');
});

// ── which points count ───────────────────────────────────────────────────

test('only suspicious points are counted', () => {
  const { el, doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  assert.equal(r.record(points([SEC, SEC, SEC], { suspicious: false })), 0);
  assert.equal(r.render(SEC), 0);

  r.record(points([SEC + 1], { severity: 'low' }));
  assert.equal(r.render(SEC + 1), 1, 'a single suspicious arrival still counts');
  assert.equal(el.textContent, '1.0');
});

test('record() reports only the arrivals the window accepted', () => {
  const { doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  const snapshot = [
    ...points([SEC, SEC]),
    ...points([SEC], { suspicious: false }), // ignored
  ];
  assert.equal(r.record(snapshot), 2, 'suspicious arrivals only');
  assert.equal(r.record(snapshot), 0, 're-delivered snapshot adds nothing');
});

test('re-delivered snapshots are not double counted', () => {
  const { el, doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  const snapshot = points(new Array(6).fill(SEC));

  r.record(snapshot);
  const first = r.rate(SEC);
  r.record(snapshot); // same payload again, e.g. the next 5s poll
  r.record(snapshot);

  assert.equal(r.rate(SEC), first, 'the mean is unchanged by re-delivery');
  assert.equal(r.render(SEC), 6, 'still the original 6 arrivals');
  assert.equal(el.textContent, '6.0');
});

test('epoch-millisecond point timestamps land in the same second as epoch-seconds', () => {
  const { doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  assert.equal(r.record(points([SEC, SEC * 1000])), 2, 'both spellings of one second count');
  assert.equal(r.record(points([SEC * 1000])), 0, 'and the ms spelling is recognised as a repeat');
  assert.equal(r.rate(SEC), 2);
});

test('points with no timestamp fall back to the wall clock', () => {
  const { doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  assert.equal(r.record([{ is_suspicious: true }]), 1);
  const rate = r.render();
  assert.ok(rate > 0, `expected a live rate, got ${rate}`);
});

test('empty and malformed snapshots are ignored, not thrown', () => {
  const { el, doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  assert.equal(r.record(null), 0);
  assert.equal(r.record([]), 0);
  assert.equal(r.record([null, undefined, {}]), 0, 'junk entries carry no traffic');
  assert.equal(r.record([{ is_suspicious: true, timestamp: 'nope' }]), 0,
    'an unusable timestamp is dropped rather than counted');
  assert.equal(r.render(SEC), 0);
  assert.equal(el.textContent, '0.0');

  assert.equal(r.record(points([SEC + 1])), 1, 'and the readout still works afterwards');
  assert.equal(r.render(SEC + 1), 1);
});

// ── the DOM target ───────────────────────────────────────────────────────

test('the element is resolved through the host window document when none is injected', () => {
  const fresh = boot(...RATE_MODULES);
  const { el, doc } = stubPps();
  fresh.document = doc; // this is the production path: core.js injects nothing

  const r = new fresh.AttackRateReadout();
  r.record(points([SEC]));
  assert.equal(r.render(SEC), 1);
  assert.equal(el.textContent, '1.0');
});

test('render() is a no-op when the overlay is not on the page', () => {
  const noTarget = { getElementById() { return null; } };
  const injected = new AttackRateReadout({ document: noTarget });
  injected.record(points([SEC]));
  assert.equal(injected.render(SEC), null, 'nothing to write to');
  assert.equal(injected.rate(SEC), 1, 'still tracking traffic for a later render');

  const headless = boot(...RATE_MODULES); // no document anywhere in this sandbox
  const r = new headless.AttackRateReadout({ document: null });
  r.record(points([SEC]));
  assert.equal(r.render(SEC), null, 'headless sandbox must not throw');
});

test('an injectable element id lets a caller retarget the readout', () => {
  const el = { id: 'other-pps', textContent: '0' };
  const doc = { getElementById: id => (id === 'other-pps' ? el : null) };
  const r = new AttackRateReadout({ document: doc, elementId: 'other-pps' });
  r.record(points([SEC]));
  assert.equal(r.render(SEC), 1);
  assert.equal(el.textContent, '1.0');
  assert.equal(AttackRateReadout.DEFAULT_ELEMENT_ID, 'map-pps', 'the overlay default is unchanged');
});

// ── construction & reset ─────────────────────────────────────────────────

test('a window can be injected instead of constructed', () => {
  const { el, doc } = stubPps();
  const window_ = new AttackRateWindow({ windowSeconds: 60 });
  const r = new AttackRateReadout({ document: doc, window: window_ });
  r.record(points([SEC, SEC]));
  assert.equal(r.render(SEC), 2);
  assert.equal(el.textContent, '2.0');
  assert.equal(window_.total(), 2, 'the injected window is the one that was fed');
});

test('constructing without AttackRateWindow is a loud error, not a silent no-op', () => {
  const bare = boot('attackreadout.js');
  assert.throws(() => new bare.AttackRateReadout(), /requires AttackRateWindow/);
});

test('clear() drops recorded arrivals', () => {
  const { el, doc } = stubPps();
  const r = new AttackRateReadout({ document: doc });
  r.record(points(new Array(3).fill(SEC)));
  assert.equal(r.render(SEC), 3);
  assert.equal(el.textContent, '3.0');
  r.clear();
  assert.equal(r.render(SEC), 0);
  assert.equal(el.textContent, '0.0');
});

// ── the live wiring (core.js + the map fragment) ─────────────────────────

test('core.js feeds and renders the overlay readout from the live snapshot', () => {
  const core = read('static/modules/core.js');
  assert.match(core, /new window\.AttackRateReadout\(/, 'the readout is constructed in core.js');
  assert.match(core, /_attackReadout\.record\(points\)/, 'the map-point snapshot feeds it');
  assert.match(core, /_attackReadout\.render\(\)/, 'the overlay is rendered through it');
  assert.doesNotMatch(core, /_overallWindow/,
    'the readout must not be hand-rolled in core.js again — that is what this module replaced');
});

test('the dashboard module chain actually loads the readout module', () => {
  const core = read('static/modules/core.js');
  assert.match(core, /\/static\/modules\/attackreadout\.js/, 'core.js injects attackreadout.js');
  assert.match(core, /typeof window\.AttackRateReadout !== 'undefined'/,
    'core.js waits for the module before feeding it');
  assert.match(read('static/dashboard.js'), /\/static\/modules\/core\.js/,
    'dashboard.js loads core.js, which is where the injection happens');
});

test('the map fragment still provides the #map-pps target for the readout', () => {
  const fragment = read('templates/fragments/threat-map.html');
  assert.match(fragment, /id="map-pps"/, '#map-pps is the element the readout writes');
  assert.match(fragment, /Attacks\/s/, 'and it is labelled as the attacks-per-second stat');
});
