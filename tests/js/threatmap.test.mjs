/* SOC with AI - Threat Map Module Unit Tests
 *
 * Loads the REAL static/modules/threatmap.js into a vm sandbox with a
 * minimal DOM shim and seeds Math.random = 0, so every SVG element the
 * module emits is deterministic and exactly assertable:
 *   - severity -> color / stroke-width palettes (attack lines + dots)
 *   - animation structure (glow, dashed animated path, particle motion,
 *     fade, source/dest pulses) and their exact timing attributes
 *   - Mercator projection geometry
 *   - legend row colors, ordering, counts
 *
 * Note: threatmap.js skips any attack whose lat/lon is falsy (0), so all
 * fixtures below use nonzero coordinates.
 *
 * Run:  node --test tests/js/threatmap.test.mjs
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MODULE_PATH = path.resolve(__dirname, '../../static/modules/threatmap.js');
const CODE = readFileSync(MODULE_PATH, 'utf8');

// Expected palettes — mirror of threatmap.js SEV_COLORS / sevWidth and the
// dot color ternary in renderThreatDots.
const LINE_COLORS = { critical: '#ff006e', high: '#ff3333', medium: '#3399ff', low: '#00ccaa', info: '#88ff44' };
const LINE_WIDTHS = { critical: 3, high: 2.5, medium: 2, low: 1.5, info: 1 };

// lon -> x on the 1000px viewbox (mirrors threatmap.js lonToX).
const lonToX = (lon) => (lon + 180) * (1000 / 360);

function makeElement(tag) {
  const node = {
    tagName: tag,
    attrs: {},
    children: [],
    style: {},
    classSet: new Set(),
    text: '',
    listeners: {},
    _html: '',
    setAttribute(k, v) { node.attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(node.attrs, k) ? node.attrs[k] : null; },
    removeAttribute(k) { delete node.attrs[k]; },
    appendChild(c) { node.children.push(c); return c; },
    addEventListener(t, fn) { (node.listeners[t] = node.listeners[t] || []).push(fn); },
    querySelectorAll() { return []; },
    set textContent(v) { node.text = String(v); },
    get textContent() { return node.text; },
  };
  node.classList = {
    add(c) { node.classSet.add(c); },
    contains(c) { return node.classSet.has(c); },
  };
  Object.defineProperty(node, 'innerHTML', {
    get() { return node._html; },
    set(v) { node._html = String(v); node.children = []; }, // innerHTML='' clears like a real element
  });
  return node;
}

/** Boot threatmap.js once; registry lets tests grab #attack-lines / #map-legend. */
function makeHarness() {
  const registry = new Map();
  const documentStub = {
    createElementNS(_ns, tag) { return makeElement(tag); },
    getElementById(id) { return registry.get(id) ?? null; },
    addEventListener() {},
  };
  const svg = makeElement('g');
  svg.id = 'attack-lines';
  registry.set('attack-lines', svg);
  const legend = makeElement('div');
  legend.id = 'map-legend';
  registry.set('map-legend', legend);

  const win = {};
  const seededMath = Object.assign(Object.create(Math), Math);
  seededMath.random = () => 0; // deterministic: dur=2, delay=0, control -30

  const sandbox = { window: win, document: documentStub, requestAnimationFrame: (cb) => cb(), Math: seededMath, console };
  vm.createContext(sandbox);
  vm.runInContext(CODE, sandbox, { filename: 'threatmap.js' });
  return { win, svg, legend };
}

// Standard geometry: src (30N, 90W) -> dst (30N, 90E). All coords nonzero:
// threatmap.js skips any attack whose lat/lon is falsy (0). With the seeded
// random the control point sits exactly 30px above the endpoints.
function attack(severity, overrides = {}) {
  return {
    severity,
    src_lat: 30, src_lon: -90,
    dst_lat: 30, dst_lon: 90,
    src_country: 'US', dst_country: 'GB',
    timestamp: Math.floor(Date.now() / 1000),
    ...overrides,
  };
}

/** Parse x,y pairs out of a path d="M.. Q.. .." attribute. */
function parseQuad(d) {
  const nums = d.match(/-?[\d.]+/g).map(Number);
  return { x1: nums[0], y1: nums[1], mx: nums[2], my: nums[3], x2: nums[4], y2: nums[5] };
}

function render(attacks, points = []) {
  const h = makeHarness();
  h.win._threatMapUpdate(attacks, points);
  return h;
}

/** SVG groups appended under #attack-lines, in render order. */
function allGroups(svg) {
  return svg.children.filter((c) => c.tagName === 'g');
}

// ── Severity → color / width mapping ─────────────────────────────────────

for (const sev of Object.keys(LINE_COLORS)) {
  test(`attack line ${sev} maps to its palette color and width`, () => {
    const { svg } = render([attack(sev)]);
    const group = allGroups(svg)[0];
    assert.equal(group.getAttribute('data-sev'), sev);
    const glow = group.children[0];
    const line = group.children[1];
    assert.equal(line.getAttribute('stroke'), LINE_COLORS[sev], 'main line stroke');
    assert.equal(Number(line.getAttribute('stroke-width')), LINE_WIDTHS[sev], 'main line width');
    assert.equal(glow.getAttribute('stroke'), LINE_COLORS[sev], 'glow stroke');
    assert.equal(Number(glow.getAttribute('stroke-width')), LINE_WIDTHS[sev] + 4, 'glow is width+4');
  });
}

test('severity outside the palette falls back to high color + default width', () => {
  const { svg } = render([attack('weird')]);
  const group = allGroups(svg)[0];
  assert.equal(group.getAttribute('data-sev'), 'weird', 'data-sev keeps the raw severity for grouping');
  assert.equal(group.children[1].getAttribute('stroke'), '#ff3333');
  assert.equal(group.children[1].getAttribute('stroke-width'), '2');
});

test('attacks missing any coordinate are skipped (no group rendered)', () => {
  const { svg } = render([
    attack('critical', { dst_lat: null, dst_lon: null }),
    attack('high'),
    attack('low', { src_lat: undefined }),
  ]);
  const groups = allGroups(svg);
  assert.equal(groups.length, 1, 'only the well-formed attack renders');
  assert.equal(groups[0].getAttribute('data-sev'), 'high');
});

test('re-render with an empty payload clears prior attack lines', () => {
  const h = makeHarness();
  h.win._threatMapUpdate([attack('critical')], []);
  assert.ok(allGroups(h.svg).length >= 1);
  h.win._threatMapUpdate([], []);
  assert.equal(allGroups(h.svg).length, 0);
});

// ── Line animation structure ─────────────────────────────────────────────

test('attack line DOM: glow, animated dashed path, particle, src/dst pulses', () => {
  const { svg } = render([attack('high')]);
  const group = allGroups(svg)[0];
  assert.equal(group.children.length, 5, 'glow, path, particle, srcPulse, dstPulse');

  const glow = group.children[0];
  assert.equal(glow.tagName, 'path');
  assert.equal(glow.getAttribute('fill'), 'none');
  assert.equal(glow.getAttribute('stroke-opacity'), '0.2');
  assert.equal(glow.getAttribute('filter'), 'url(#attack-glow)');

  const line = group.children[1];
  assert.equal(line.getAttribute('stroke-linecap'), 'round');
  assert.equal(line.getAttribute('stroke-dasharray'), '6 4');
  assert.equal(line.getAttribute('d'), glow.getAttribute('d'), 'line and glow share the curve');
  assert.ok(line.classList.contains('attack-line-animated'), 'dash animation class applied');
  assert.equal(line.style.animationDelay, '0s', 'delay seeded to 0');

  // Geometry from the rendered curve: line starts at src, ends at dst,
  // quadratic control at the x-midpoint, exactly 30px above the endpoints
  // (seeded random = 0).
  const g = parseQuad(line.getAttribute('d'));
  assert.equal(g.x1, lonToX(-90), 'starts at src lon -90');
  assert.equal(g.x2, lonToX(90), 'ends at dst lon 90');
  assert.equal(g.mx, (g.x1 + g.x2) / 2, 'control x = endpoint midpoint');
  assert.equal(g.my, Math.min(g.y1, g.y2) - 30, 'control 30px above lower endpoint');

  const particle = group.children[2];
  assert.equal(particle.tagName, 'circle');
  assert.equal(particle.getAttribute('r'), '3');
  assert.equal(particle.getAttribute('fill'), '#ff3333');
  assert.equal(particle.getAttribute('filter'), 'url(#attack-glow-bright)');
  assert.equal(particle.children.length, 2, 'animateMotion + opacity fade');

  const motion = particle.children[0];
  assert.equal(motion.tagName, 'animateMotion');
  assert.equal(motion.getAttribute('dur'), '2s', 'dur = 2 + random*2 seeded to 2');
  assert.equal(motion.getAttribute('repeatCount'), 'indefinite');
  assert.equal(motion.getAttribute('begin'), '0s');
  assert.equal(motion.getAttribute('path'), line.getAttribute('d'), 'particle travels the same curve');

  const fade = particle.children[1];
  assert.equal(fade.getAttribute('attributeName'), 'opacity');
  assert.equal(fade.getAttribute('values'), '0;1;1;0');
  assert.equal(fade.getAttribute('keyTimes'), '0;0.1;0.8;1');
  assert.equal(fade.getAttribute('dur'), '2s');

  const srcPulse = group.children[3];
  assert.equal(Number(srcPulse.getAttribute('cx')), g.x1, 'src pulse on the source coordinate');
  assert.equal(Number(srcPulse.getAttribute('cy')), g.y1);
  assert.equal(srcPulse.getAttribute('r'), '3');
  const srcAnim = srcPulse.children[0];
  assert.equal(srcAnim.getAttribute('attributeName'), 'r');
  assert.equal(srcAnim.getAttribute('values'), '2;6;2');
  assert.equal(srcAnim.getAttribute('dur'), '2s');
  assert.equal(srcAnim.getAttribute('begin'), '0s');

  const dstPulse = group.children[4];
  assert.equal(Number(dstPulse.getAttribute('cx')), g.x2, 'dst pulse on the destination coordinate');
  assert.equal(Number(dstPulse.getAttribute('cy')), g.y2);
  const dstAnim = dstPulse.children[0];
  assert.equal(dstAnim.getAttribute('values'), '2;6;2');
  assert.equal(dstAnim.getAttribute('dur'), '2s');
  assert.equal(dstAnim.getAttribute('begin'), '0.5s', 'dst pulse trails src by 0.5s');
});

test('particle and pulses share the attack severity color', () => {
  const { svg } = render([attack('critical')]);
  const group = allGroups(svg)[0];
  const color = '#ff006e';
  assert.equal(group.children[2].getAttribute('fill'), color, 'particle');
  assert.equal(group.children[3].getAttribute('fill'), color, 'src pulse');
  assert.equal(group.children[4].getAttribute('fill'), color, 'dst pulse');
});

// ── Geometry / projection ────────────────────────────────────────────────

test('Mercator projection maps lon -180/180 to x=0/1000 on the 1000px viewbox', () => {
  const { svg } = render([
    attack('medium', { src_lon: -180, dst_lon: -90 }),
    attack('medium', { src_lon: 180, dst_lon: 90 }),
  ]);
  const groups = allGroups(svg);
  assert.equal(groups.length, 2);
  assert.match(groups[0].children[1].getAttribute('d'), /^M0,/);
  assert.match(groups[1].children[1].getAttribute('d'), /^M1000,/);
});

test('quadratic control point arcs above the endpoint line regardless of latitudes', () => {
  const { svg } = render([attack('low', { src_lat: 40, dst_lat: -30 })]);
  const g = parseQuad(allGroups(svg)[0].children[1].getAttribute('d'));
  assert.equal(g.mx, (g.x1 + g.x2) / 2, 'control on x midpoint');
  assert.ok(Math.min(g.y1, g.y2) - g.my >= 30, `control rises >=30px (my=${g.my})`);
  assert.ok(g.x1 >= 0 && g.x2 <= 1000, 'x endpoints within viewbox');
  assert.ok(g.y1 >= -250 && g.y2 <= 500, 'latitudes 40N..30S stay on/near the map');
});

// ── Threat dots ──────────────────────────────────────────────────────────

test('threat dot colors: critical/high special-cased, others default blue', () => {
  const sevs = [
    { severity: 'critical', lon: 10 },
    { severity: 'high', lon: 20 },
    { severity: 'medium', lon: 40 },
    { severity: 'info', lon: 60 },
  ];
  const pts = sevs.map((s, i) => ({ severity: s.severity, lat: 30, lon: s.lon, count: 1, src_country: 'US' }));
  const { svg } = render([], pts);
  const groups = allGroups(svg);
  assert.equal(groups.length, pts.length);
  groups.forEach((g, i) => {
    const dot = g.children[0];
    const expected = s => (s === 'critical' ? '#ff006e' : s === 'high' ? '#ff3333' : '#3399ff');
    assert.equal(dot.getAttribute('fill'), expected(pts[i].severity), `severity ${pts[i].severity}`);
    assert.equal(dot.getAttribute('cx'), String(lonToX(pts[i].lon)), 'lon -> x');
  });
});

test('dot radius scales with count, capped at 8', () => {
  const { svg } = render([], [
    { severity: 'high', lat: 30, lon: 10, count: 1 },
    { severity: 'high', lat: 30, lon: 20, count: 5 },
    { severity: 'high', lat: 30, lon: 30, count: 50 },
  ]);
  const dots = allGroups(svg).map((g) => g.children[0]);
  assert.equal(Number(dots[0].getAttribute('r')), 4, '3 + count(1)');
  assert.equal(Number(dots[1].getAttribute('r')), 8, '3 + count(5)');
  assert.equal(Number(dots[2].getAttribute('r')), 8, 'capped at 8');
});

test('each dot gets a pulsing ring with r and opacity animation', () => {
  const { svg } = render([], [{ severity: 'critical', lat: 30, lon: 10, count: 1 }]);
  const group = allGroups(svg)[0];
  const dot = group.children[0];
  const ring = group.children[1];
  assert.equal(ring.getAttribute('fill'), 'none');
  assert.equal(ring.children.length, 2, 'r anim + opacity anim');
  assert.equal(ring.children[0].getAttribute('attributeName'), 'r');
  const dotR = Number(dot.getAttribute('r'));
  assert.equal(ring.children[0].getAttribute('values'), `${dotR};${dotR + 6};${dotR}`);
  assert.equal(ring.children[0].getAttribute('dur'), '3s');
  assert.equal(ring.children[0].getAttribute('repeatCount'), 'indefinite');
});

// ── Legend ───────────────────────────────────────────────────────────────

test('legend rows follow SEV_ORDER with palette colors, counts, sparkline, total', () => {
  const { legend, win } = makeHarness();
  const now = Math.floor(Date.now() / 1000);
  const attacks = [
    attack('critical', { timestamp: now }),
    attack('critical', { timestamp: now - 1 }),
    attack('medium', { timestamp: now }),
    attack('info', { timestamp: now }),
  ];
  win._updateMapLegend(attacks);
  const html = legend.innerHTML;
  const order = Object.keys(LINE_COLORS); // critical..info
  // present severities appear in SEV_ORDER
  for (let i = 0; i < order.length - 1; i++) {
    const a = html.indexOf(`data-sev="${order[i]}"`);
    const b = html.indexOf(`data-sev="${order[i + 1]}"`);
    if (a !== -1 && b !== -1) assert.ok(a < b, `${order[i]} before ${order[i + 1]}`);
  }
  for (const sev of ['critical', 'medium', 'info']) {
    const color = LINE_COLORS[sev];
    assert.ok(html.includes(`data-sev="${sev}"`), `row for ${sev}`);
    assert.ok(html.includes(`background:${color}`), `dot color ${color} for ${sev}`);
    assert.ok(html.includes('legend-spark'), `sparkline for ${sev}`);
    assert.ok(html.includes(`stroke="${color}"`), `sparkline stroke ${color} for ${sev}`);
  }
  // absent severities render no row; counts reflect the payload
  assert.ok(!html.includes('data-sev="low"'), 'no row for absent low');
  assert.match(html, /data-sev="critical"[^]*?text-align:right">2</, 'critical count 2');
  assert.ok(html.endsWith(`${attacks.length} total attacks</div>`), 'total footer');
});

test('legend renders unknown severities in gray and counts attacks only once across calls', () => {
  const { legend, win } = makeHarness();
  const now = Math.floor(Date.now() / 1000);
  const attacks = [
    attack('critical', { timestamp: now }),
    attack('mystery', { timestamp: now }),
  ];
  win._updateMapLegend(attacks);
  win._updateMapLegend(attacks); // same timestamps -> watermark prevents double counting
  const html = legend.innerHTML;
  assert.ok(html.includes('data-sev="mystery"'));
  assert.ok(html.includes('background:#888'), 'unknown severity row gray');
  assert.match(html, /data-sev="critical"[^]*?text-align:right">1</, 'critical counted once, not twice');
});
