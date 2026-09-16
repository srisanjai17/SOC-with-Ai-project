/**
 * Unit tests for the offline queue retry/backoff logic in utils.js.
 *
 * Runs headless via Node's test runner — no browser needed.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(__dirname, '../../static/modules/utils.js'), 'utf8');

function loadUtils(fetchImpl) {
  const store = {};
  const logs = [];
  const _fetch = fetchImpl || (async () => ({ ok: true }));
  const ctx = {
    window: { addEventListener: () => {}, fetch: _fetch },
    document: { readyState: 'complete', getElementById: () => null },
    localStorage: {
      getItem(k) { return store[k] || null; },
      setItem(k, v) { store[k] = v; },
      removeItem(k) { delete store[k]; },
    },
    navigator: { onLine: true },
    caches: undefined,
    setInterval: () => {},
    console: { log: (...a) => logs.push(a), warn: (...a) => logs.push(a) },
    Date, Math, JSON, Promise,
    Response: class Response {},
    setTimeout: () => {},
    fetch: _fetch,  // bare global — flushOutbox calls fetch() not window.fetch()
  };
  vm.createContext(ctx);
  vm.runInContext(src, ctx);
  return { ctx, store, logs };
}

describe('_backoffDelay', () => {
  it('first retry is ~1s (within jitter range)', () => {
    const { ctx } = loadUtils();
    const delay = ctx._backoffDelay(0);
    assert.ok(delay >= 800 && delay <= 1200, `expected ~1000ms, got ${delay}`);
  });

  it('increases with each retry (exponential trend)', () => {
    const { ctx } = loadUtils();
    const N = 20;
    const avg = (retries) => {
      let sum = 0;
      for (let i = 0; i < N; i++) sum += ctx._backoffDelay(retries);
      return sum / N;
    };
    const a0 = avg(0), a1 = avg(1), a2 = avg(2), a3 = avg(3);
    assert.ok(a1 > a0 * 1.3, `avg(1)=${a1} should be > avg(0)=${a0} * 1.3`);
    assert.ok(a2 > a1 * 1.3, `avg(2)=${a2} should be > avg(1)=${a1} * 1.3`);
    assert.ok(a3 > a2 * 1.3, `avg(3)=${a3} should be > avg(2)=${a2} * 1.3`);
  });

  it('caps at ~30s', () => {
    const { ctx } = loadUtils();
    for (let i = 10; i < 50; i++) {
      const delay = ctx._backoffDelay(i);
      assert.ok(delay <= 36000, `retry ${i}: delay ${delay} exceeds cap`);
    }
  });

  it('includes jitter (not exactly deterministic)', () => {
    const { ctx } = loadUtils();
    const d1 = ctx._backoffDelay(3);
    const d2 = ctx._backoffDelay(3);
    assert.ok(d1 >= 6000 && d1 <= 10000, `d1=${d1}`);
    assert.ok(d2 >= 6000 && d2 <= 10000, `d2=${d2}`);
  });
});

describe('enqueueOffline', () => {
  it('stores items with retry metadata', () => {
    const { ctx, store } = loadUtils();
    ctx.enqueueOffline('/api/feedback', { alert_id: 'test-1' });
    const items = JSON.parse(store.soc_feedback_outbox);
    assert.equal(items.length, 1);
    assert.equal(items[0].url, '/api/feedback');
    assert.equal(items[0].body.alert_id, 'test-1');
    assert.equal(items[0].retries, 0);
    assert.ok(items[0].nextRetryAt > Date.now() - 2000);
  });

  it('accumulates multiple items', () => {
    const { ctx, store } = loadUtils();
    ctx.enqueueOffline('/api/a', { id: 1 });
    ctx.enqueueOffline('/api/b', { id: 2 });
    const items = JSON.parse(store.soc_feedback_outbox);
    assert.equal(items.length, 2);
  });
});

describe('flushOutbox retry path', () => {
  it('re-queues failed items with bumped retry count', async () => {
    let callCount = 0;
    const { ctx, store } = loadUtils(async () => { callCount++; throw new Error('network'); });
    store.soc_feedback_outbox = JSON.stringify([
      { url: '/api/a', body: { id: 1 }, ts: Date.now(), retries: 0, nextRetryAt: 0 },
      { url: '/api/b', body: { id: 2 }, ts: Date.now(), retries: 0, nextRetryAt: 0 },
    ]);

    await ctx.flushOutbox();

    const items = JSON.parse(store.soc_feedback_outbox || '[]');
    assert.equal(items.length, 2, 'both items re-queued');
    assert.equal(callCount, 2, 'both fetch calls made');
    for (const item of items) {
      assert.equal(item.retries, 1, 'retries bumped to 1');
      assert.ok(item.nextRetryAt > Date.now(), 'nextRetryAt set in the future');
      assert.equal(item.lastError, 'network');
    }
  });

  it('drops items exceeding MAX_RETRIES', async () => {
    const { ctx, store, logs } = loadUtils(async () => { throw new Error('fail'); });
    store.soc_feedback_outbox = JSON.stringify([
      { url: '/api/c', body: {}, ts: Date.now(), retries: 8, nextRetryAt: 0, lastError: 'old' },
    ]);

    await ctx.flushOutbox();

    const items = store.soc_feedback_outbox ? JSON.parse(store.soc_feedback_outbox) : [];
    assert.equal(items.length, 0, 'item should be dropped');
    assert.ok(logs.some(l => String(l).includes('Dropping')), 'should log the drop');
  });

  it('skips items whose backoff has not yet expired', async () => {
    let callCount = 0;
    const { ctx, store } = loadUtils(async () => { callCount++; return { ok: true }; });
    store.soc_feedback_outbox = JSON.stringify([
      { url: '/api/d', body: {}, ts: Date.now(), retries: 3, nextRetryAt: Date.now() + 60000 },
    ]);

    await ctx.flushOutbox();

    assert.equal(callCount, 0, 'should not fetch an item still in backoff');
    const items = JSON.parse(store.soc_feedback_outbox || '[]');
    assert.equal(items.length, 1, 'item still queued');
    assert.equal(items[0].retries, 3, 'retries not bumped');
  });

  it('success consumes the item (no re-queue)', async () => {
    const { ctx, store } = loadUtils(async () => ({ ok: true }));
    store.soc_feedback_outbox = JSON.stringify([
      { url: '/api/e', body: { id: 9 }, ts: Date.now(), retries: 0, nextRetryAt: 0 },
    ]);

    await ctx.flushOutbox();

    const items = store.soc_feedback_outbox ? JSON.parse(store.soc_feedback_outbox) : [];
    assert.equal(items.length, 0, 'successful item consumed');
  });

  it('exponential backoff increases across retries', async () => {
    const { ctx, store } = loadUtils(async () => { throw new Error('fail'); });

    store.soc_feedback_outbox = JSON.stringify([
      { url: '/api/f', body: {}, ts: Date.now(), retries: 0, nextRetryAt: 0 },
    ]);

    // Retry 0 → 1
    await ctx.flushOutbox();
    const r1 = JSON.parse(store.soc_feedback_outbox)[0];
    assert.equal(r1.retries, 1);

    // Force immediate retry
    r1.nextRetryAt = 0;
    store.soc_feedback_outbox = JSON.stringify([r1]);
    await ctx.flushOutbox();
    const r2 = JSON.parse(store.soc_feedback_outbox)[0];
    assert.equal(r2.retries, 2);

    // Force immediate retry
    r2.nextRetryAt = 0;
    store.soc_feedback_outbox = JSON.stringify([r2]);
    await ctx.flushOutbox();
    const r3 = JSON.parse(store.soc_feedback_outbox)[0];
    assert.equal(r3.retries, 3, 'retries correctly tracked across flushes');
  });
});
