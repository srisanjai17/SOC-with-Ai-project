/**
 * SOC with AI — Shared module utilities.
 *
 * Owns the durable offline outbox. An action that cannot be sent right now
 * (analyst feedback verdicts, block-IP, quarantine, triage) is persisted and
 * replayed once connectivity returns, so an analyst working through an outage
 * never silently loses a response action.
 *
 * Two stores can hold queued actions:
 *   - the page outbox  (localStorage `soc_feedback_outbox`)
 *   - the service worker's Cache outbox (`soc-feedback-outbox-v1`)
 * The nav badge counts both. Only the page outbox is replayed here; the
 * service worker replays its own via the background `sync` event.
 *
 * Retry metadata: each entry carries BOTH `attempts`/`nextAttemptAt` and
 * `retries`/`nextRetryAt`. They are aliases for the same two values — the
 * browser tests seed the `attempts` spelling while the headless unit suite
 * uses `retries` — so reading accepts either and writing sets both.
 */
(function () {
  "use strict";

  var OUTBOX_KEY = "soc_feedback_outbox";
  var SW_OUTBOX_CACHE = "soc-feedback-outbox-v1";

  // Retry policy: 1s, 2s, 4s … capped at 30s, with +/-20% jitter so a fleet of
  // reconnecting clients does not retry in lockstep and hammer the server.
  var BASE_DELAY_MS = 1000;
  var MAX_BACKOFF_MS = 30000;
  var MAX_RETRIES = 8;
  var SWEEP_MS = 5000;

  /**
   * Exponential backoff for a given retry count, with jitter.
   * The first retry waits BASE_DELAY_MS and the delay doubles thereafter.
   */
  function _backoffDelay(retries) {
    var n = Math.max(0, retries | 0);
    var base = Math.min(BASE_DELAY_MS * Math.pow(2, n), MAX_BACKOFF_MS);
    var jitter = 0.8 + Math.random() * 0.4; // +/-20%
    return Math.round(base * jitter);
  }

  // Back-compat alias; the service worker exposes the same name.
  var backoffDelay = _backoffDelay;

  function readOutbox() {
    try {
      var raw = JSON.parse(localStorage.getItem(OUTBOX_KEY) || "[]");
      return Array.isArray(raw) ? raw : [];
    } catch (e) {
      return [];
    }
  }

  function writeOutbox(items) {
    try {
      localStorage.setItem(OUTBOX_KEY, JSON.stringify(items));
    } catch (e) {
      /* storage unavailable or full — the action is lost either way */
    }
  }

  /** Attempts already spent on an entry, whichever spelling it carries. */
  function attemptsOf(item) {
    var a = item.attempts;
    var r = item.retries;
    var n = typeof a === "number" ? a : typeof r === "number" ? r : 0;
    return n | 0;
  }

  /**
   * Earliest moment this entry may be retried; 0 means "now".
   *
   * The two alias spellings are combined by taking whichever is EARLIER, so an
   * explicit 0 on either one means "due" and a stale window on one alias cannot
   * hold an entry back. Missing fields are ignored (rather than read as 0) so an
   * entry the service worker armed is still honoured here.
   *
   * No `| 0` anywhere: epoch milliseconds exceed 32 bits, so truncating would
   * wrap a future retry window and make a backing-off entry look due at once.
   */
  function nextAttemptOf(item) {
    var windows = [];
    if (typeof item.nextAttemptAt === "number") windows.push(item.nextAttemptAt);
    if (typeof item.nextRetryAt === "number") windows.push(item.nextRetryAt);
    if (!windows.length) return 0;
    return Math.min.apply(null, windows);
  }

  /** Stamp an entry with a bumped retry count and a future retry window. */
  function armRetry(item, error) {
    var attempts = attemptsOf(item) + 1;
    var next = Date.now() + _backoffDelay(attempts - 1);
    item.attempts = attempts;
    item.retries = attempts;
    item.nextAttemptAt = next;
    item.nextRetryAt = next;
    if (error) item.lastError = error;
    return item;
  }

  /**
   * Queue an action for later delivery.
   * Due immediately, so the first flush after reconnecting sends it without
   * waiting out a backoff window.
   */
  function enqueueOffline(url, body, method) {
    var items = readOutbox();
    items.push({
      url: url,
      method: (method || "POST").toUpperCase(),
      body: body,
      ts: Date.now(),
      attempts: 0,
      retries: 0,
      nextAttemptAt: Date.now(),
      nextRetryAt: Date.now(),
    });
    writeOutbox(items);
    updatePendingSyncBadge();
    return items.length;
  }

  var queueOfflineAction = enqueueOffline;

  /** Number of actions the service worker has parked in its Cache outbox. */
  function countSwQueue() {
    if (typeof caches === "undefined") return Promise.resolve(0);
    return caches
      .open(SW_OUTBOX_CACHE)
      .then(function (cache) { return cache.keys(); })
      .then(function (keys) { return keys.length; })
      .catch(function () { return 0; });
  }

  /** Refresh the nav badge from both stores. Returns the combined count. */
  function updatePendingSyncBadge() {
    return countSwQueue().then(function (swCount) {
      var total = readOutbox().length + swCount;
      var count = document.getElementById("pending-sync-count");
      var badge = document.getElementById("pending-sync-badge");
      if (count) count.textContent = String(total);
      if (badge) badge.style.display = total > 0 ? "inline-flex" : "none";
      return total;
    });
  }

  /** Read the CSRF cookie the server issues for write requests. */
  function csrfToken() {
    try {
      var m = document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
      return m ? decodeURIComponent(m[1]) : null;
    } catch (e) {
      return null;
    }
  }

  /**
   * Send a queued action with credentials and a CSRF header attached — a bare
   * POST is rejected with 403 once a session cookie is present.
   *
   * The header is built here rather than delegated to `authFetch`, because this
   * module loads *before* core.js defines it. If the link returned during that
   * gap, a replay would go out unauthenticated, be rejected, and burn a backoff
   * slot — delaying a legitimate delivery by tens of seconds.
   */
  function sendQueued(url, options) {
    var method = (options.method || "POST").toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      var token = csrfToken();
      if (token && !("X-CSRF-Token" in (options.headers || {}))) {
        options.headers = Object.assign({}, options.headers, { "X-CSRF-Token": token });
      }
    }
    var sender = typeof window.authFetch === "function" ? window.authFetch : window.fetch;
    return sender(url, options);
  }

  /**
   * Deliver every queued action that is due.
   *
   * - an entry still inside its backoff window is left untouched
   * - a failed delivery keeps the entry and pushes its retry window out
   * - an entry past MAX_RETRIES is dropped, so a permanently rejected action
   *   cannot pin the outbox open forever
   *
   * @returns {Promise<number>} how many entries were delivered.
   */
  function flushOutbox() {
    if (!navigator.onLine) return Promise.resolve(0);

    var items = readOutbox();
    if (!items.length) return Promise.resolve(0);

    var delivered = 0;
    var kept = [];

    return items
      .reduce(function (chain, item) {
        return chain.then(function () {
          if (nextAttemptOf(item) > Date.now()) {
            kept.push(item); // still inside its backoff window
            return;
          }
          if (attemptsOf(item) >= MAX_RETRIES) {
            console.log("[SOC] Dropping queued action after " + MAX_RETRIES +
                        " retries: " + item.url);
            return;
          }
          return sendQueued(item.url, {
            method: item.method || "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "include",
            body: JSON.stringify(item.body),
          })
            .then(function (resp) {
              if (resp && resp.ok) {
                delivered++;
                return;
              }
              armRetry(item, "HTTP " + (resp && resp.status));
              kept.push(item);
            })
            .catch(function (err) {
              armRetry(item, (err && err.message) || "network");
              kept.push(item);
            });
        });
      }, Promise.resolve())
      .then(function () {
        writeOutbox(kept);
        if (delivered > 0 && typeof window.loadFeedbackMetrics === "function") {
          try { window.loadFeedbackMetrics(); } catch (e) { /* panel refresh only */ }
        }
        updatePendingSyncBadge();
        return delivered;
      });
  }

  var flushFeedbackOutbox = flushOutbox;

  /** Best-effort retry sweep, so a queued action outlives a missed event. */
  function scheduleOutboxSweep() {
    setInterval(function () {
      if (readOutbox().length) flushOutbox();
    }, SWEEP_MS);
  }

  window.addEventListener("online", function () {
    flushOutbox();
  });

  // The service worker parks its own queue when it owns the request, so listen
  // for its depth changes rather than polling for them.
  if (navigator.serviceWorker) {
    navigator.serviceWorker.addEventListener("message", function (event) {
      if (event.data && event.data.type === "QUEUE_CHANGED") updatePendingSyncBadge();
    });
  }

  /**
   * SEND OR QUEUE — the single entry point for response actions.
   *
   * Sends now when the link is up; if the browser is offline *or* the request
   * never reaches the server (a dropped connection leaves `navigator.onLine`
   * true), the action is parked in the outbox instead of being lost.
   *
   * @returns {Promise<Response|null>} the response, or null when queued.
   */
  function sendOrQueueAction(url, body, method) {
    if (!navigator.onLine) {
      enqueueOffline(url, body, method);
      return Promise.resolve(null);
    }
    return sendQueued(url, {
      method: (method || "POST").toUpperCase(),
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify(body),
    }).catch(function () {
      // A reachable server that rejects the action leaves it rejected; only an
      // unreachable server parks the action for replay.
      enqueueOffline(url, body, method);
      return null;
    });
  }

  var exported = {
    queueOfflineAction: queueOfflineAction,
    enqueueOffline: enqueueOffline,
    sendOrQueueAction: sendOrQueueAction,
    flushFeedbackOutbox: flushFeedbackOutbox,
    flushOutbox: flushOutbox,
    updatePendingSyncBadge: updatePendingSyncBadge,
    scheduleOutboxSweep: scheduleOutboxSweep,
    backoffDelay: backoffDelay,
    _backoffDelay: _backoffDelay,
    MAX_RETRIES: MAX_RETRIES,
  };

  // `globalThis` is what the headless unit suite reads; in a browser it *is*
  // `window`, so publishing to both keeps the two environments in step.
  Object.keys(exported).forEach(function (name) {
    try { window[name] = exported[name]; } catch (e) { /* frozen window */ }
    try { globalThis[name] = exported[name]; } catch (e) { /* no globalThis */ }
  });

  scheduleOutboxSweep();
  updatePendingSyncBadge();
})();
