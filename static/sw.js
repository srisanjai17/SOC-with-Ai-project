/**
 * SOC with AI — Service Worker
 * Offline-first caching so the dashboard works during network outages.
 *
 * Strategy:
 *   - App shell (HTML, CSS, JS): cache-first, serve from cache immediately
 *   - API calls: network-first, fall back to cached responses
 *   - Static assets: cache-first with background update
 */

// Bump these together: a new name makes the activate handler purge the old
// shell, so a stale cached dashboard cannot pin an outdated release.
const CACHE_NAME = 'soc-ai-v3';
const STATIC_CACHE = 'soc-ai-static-v3';
const API_CACHE = 'soc-ai-api-v3';

// App shell — these are cached on install for instant offline loading
const APP_SHELL = [
  '/',
  '/login',
  '/static/dashboard.css',
  '/static/dashboard.js',
  '/static/og-image.png',
];

// API endpoints to cache for offline access
const API_ENDPOINTS = [
  '/api/auth/me',
  '/api/training/status',
  '/api/scorer',
  '/api/feedback-metrics',
  '/api/capture/status',
  '/api/watchdog/stats',
  '/api/watchdog/devices',
  '/api/watchdog/alerts',
  '/api/firewall/rules',
  '/api/compliance/stats',
  '/api/audit/stats',
  '/api/analytics/metrics',
  '/api/threat-intel/stats',
];

//  Offline action outbox 
// Write actions (analyst feedback, block / quarantine) issued while offline are
// parked here and replayed via the background 'sync' event, so an analyst
// working through an outage does not silently lose a response action.

const FEEDBACK_OUTBOX = 'soc-feedback-outbox-v1';
const QUEUE_KEY_PREFIX = '/__soc_queue/';
const SYNC_TAG = 'soc-feedback-sync';
const RETRY_BASE_MS = 2000;
const MAX_BACKOFF_MS = 60000;
const SWEEP_MS = 5000;

// Watchdog response actions that must survive an outage.
const DEVICE_ACTION_RE = /^\/api\/watchdog\/device\/[^/]+\/(block|quarantine|unblock)$/;

// Fulfilling a queued action only needs a replay; a failed replay is retried
// with backoff, so a rejected action is never mistaken for a lost one.
const QUEUEABLE_PATHS = ['/api/feedback/standalone', '/api/quarantine/ip', '/api/isolate/ip'];

/** Write actions worth queueing instead of dropping when the network is down. */
function isQueueableAction(url, method) {
  if (method !== 'POST') return false;
  const path = new URL(url).pathname;
  if (QUEUEABLE_PATHS.includes(path)) return true;
  return DEVICE_ACTION_RE.test(path);
}

/** Exponential backoff for a given attempt count (1st retry waits BASE). */
function backoffDelay(attempts) {
  const n = Math.max(1, attempts | 0);
  return Math.min(RETRY_BASE_MS * Math.pow(2, n - 1), MAX_BACKOFF_MS);
}

/** Persist one request into the Cache outbox and ask for a background sync. */
async function enqueueAction(request) {
  const cache = await caches.open(FEEDBACK_OUTBOX);
  const key = QUEUE_KEY_PREFIX + Date.now() + '-' + Math.random().toString(36).slice(2);
  await cache.put(
    key,
    new Response(
      JSON.stringify({
        url: request.url,
        method: request.method,
        headers: Object.fromEntries(request.headers),
        body: await request.clone().text(),
        queuedAt: Date.now(),
        attempts: 0,
        nextAttemptAt: 0,
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    )
  );
  try {
    if (self.registration && self.registration.sync) {
      await self.registration.sync.register(SYNC_TAG);
    }
  } catch (err) {
    // Background sync unsupported — the page sweep still drains this outbox.
  }
  await notifyClients();
  return key;
}

/** Push a failed entry's backoff window out. */
async function deferEntry(cache, key, entry) {
  entry.attempts = (entry.attempts || 0) + 1;
  entry.nextAttemptAt = Date.now() + backoffDelay(entry.attempts);
  await cache.put(
    key,
    new Response(JSON.stringify(entry), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  );
}

/** Tell open pages the queue depth changed so the badge can refresh. */
async function notifyClients() {
  try {
    const clients = await self.clients.matchAll({ type: 'window' });
    clients.forEach((client) => client.postMessage({ type: 'QUEUE_CHANGED' }));
  } catch (err) {
    // No clients reachable.
  }
}

/** Replay every queued action that is due. Failed entries back off. */
async function replayFeedbackOutbox() {
  const cache = await caches.open(FEEDBACK_OUTBOX);
  const keys = await cache.keys();
  if (!keys.length) return 0;

  let delivered = 0;
  for (const key of keys) {
    const cached = await cache.match(key);
    if (!cached) continue;
    let entry;
    try {
      entry = await cached.json();
    } catch (err) {
      await cache.delete(key); // unreadable entry can never be replayed
      continue;
    }
    if ((entry.nextAttemptAt || 0) > Date.now()) continue; // still backing off
    try {
      const resp = await fetch(entry.url, {
        method: entry.method || 'POST',
        headers: entry.headers || {},
        body: entry.body || undefined,
      });
      if (resp.ok) {
        await cache.delete(key);
        delivered++;
      } else {
        await deferEntry(cache, key, entry);
      }
    } catch (err) {
      await deferEntry(cache, key, entry);
    }
  }

  if (delivered) await notifyClients();
  return delivered;
}

/** Best-effort retry sweep; the page's own sweep is the primary safety net. */
let _retrySweepTimer = null;
function scheduleRetrySweep() {
  if (_retrySweepTimer) return;
  _retrySweepTimer = setInterval(() => {
    replayFeedbackOutbox();
  }, SWEEP_MS);
}

//  Queueable write requests 
async function queueableAction(request) {
  try {
    return await fetch(request);
  } catch (err) {
    await enqueueAction(request);
    return new Response(
      JSON.stringify({
        queued_offline: true,
        message: 'Offline — action queued for sync',
      }),
      { status: 202, headers: { 'Content-Type': 'application/json' } }
    );
  }
}

//  Install: cache app shell 
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(STATIC_CACHE)
      .then((cache) => {
        console.log('[SW] Caching app shell');
        return cache.addAll(APP_SHELL);
      })
      .then(() => self.skipWaiting())
  );
});

//  Activate: clean old caches 
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          // Keep the outbox: an analyst's queued response actions must survive
          // a service-worker update, not be evicted with the stale shell.
          .filter((key) => key !== STATIC_CACHE && key !== API_CACHE && key !== FEEDBACK_OUTBOX)
          .map((key) => {
            console.log('[SW] Removing old cache:', key);
            return caches.delete(key);
          })
      )
    ).then(() => self.clients.claim())
  );
});

//  Fetch: routing strategy 
self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);

  // Non-GET requests are normally left to the network, but a queueable action
  // that fails must be parked for replay rather than lost.
  if (request.method !== 'GET') {
    if (isQueueableAction(request.url, request.method)) {
      event.respondWith(queueableAction(request));
    }
    return;
  }

  // Skip WebSocket connections
  if (url.protocol === 'ws:' || url.protocol === 'wss:') return;

  // API calls: network-first with cache fallback
  if (url.pathname.startsWith('/api/')) {
    event.respondWith(networkFirstWithCache(request));
    return;
  }

  // JS files: network-first (so updates propagate immediately)
  if (url.pathname.endsWith('.js')) {
    event.respondWith(networkFirstWithCache(request));
    return;
  }

  // Other static assets: cache-first with network update
  if (url.pathname.startsWith('/static/') || url.pathname.match(/\.(css|png|jpg|svg|ico|woff2?)$/)) {
    event.respondWith(cacheFirstWithNetworkUpdate(request));
    return;
  }

  // HTML pages: cache-first (app shell)
  if (request.headers.get('accept')?.includes('text/html')) {
    event.respondWith(cacheFirstWithNetworkUpdate(request));
    return;
  }

  // Everything else: network-first
  event.respondWith(networkFirst(request));
});

//  Strategies 

/**
 * Network-first: try network, fall back to cache.
 * Good for API calls where fresh data is preferred but cached is acceptable.
 */
async function networkFirstWithCache(request) {
  try {
    const response = await fetch(request);
    // Cache successful API responses
    if (response.ok) {
      const cache = await caches.open(API_CACHE);
      cache.put(request, response.clone());
    }
    return response;
  } catch (err) {
    // Network failed — try cache
    const cached = await caches.match(request);
    if (cached) {
      // Add offline header so dashboard knows it's stale
      const offlineResponse = new Response(cached.body, {
        status: cached.status,
        statusText: cached.statusText,
        headers: {
          ...Object.fromEntries(cached.headers),
          'X-Served-From': 'sw-cache',
          'X-Cached-At': new Date().toISOString(),
        },
      });
      return offlineResponse;
    }
    // Nothing cached — return offline fallback
    return new Response(JSON.stringify({
      error: 'Offline',
      message: 'Network unavailable. Showing last cached data.',
      offline: true,
      timestamp: new Date().toISOString(),
    }), {
      status: 503,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

/**
 * Cache-first with network update: serve from cache instantly,
 * fetch in background to update cache for next time.
 */
async function cacheFirstWithNetworkUpdate(request) {
  const cached = await caches.match(request);
  if (cached) {
    // Update cache in background
    fetch(request).then((response) => {
      if (response.ok) {
        caches.open(STATIC_CACHE).then((cache) => cache.put(request, response));
      }
    }).catch(() => {});
    return cached;
  }
  // Not cached — fetch and cache
  try {
    const response = await fetch(request);
    if (response.ok) {
      const cache = await caches.open(STATIC_CACHE);
      cache.put(request, response.clone());
    }
    return response;
  } catch (err) {
    return new Response('Offline', { status: 503 });
  }
}

/**
 * Network-only: no cache fallback.
 */
async function networkFirst(request) {
  try {
    return await fetch(request);
  } catch (err) {
    const cached = await caches.match(request);
    return cached || new Response('Offline', { status: 503 });
  }
}

//  Background sync: replay queued actions when connectivity returns 
self.addEventListener('sync', (event) => {
  if (event.tag === SYNC_TAG) {
    event.waitUntil(replayFeedbackOutbox());
    scheduleRetrySweep();
  }
});

//  Message handling: force cache update from dashboard 
self.addEventListener('message', (event) => {
  if (event.data?.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
  if (event.data?.type === 'CACHE_STATUS') {
    // Report cache status to dashboard
    caches.keys().then((keys) => {
      event.ports?.[0]?.postMessage({
        caches: keys,
        cacheName: CACHE_NAME,
      });
    });
  }
});
