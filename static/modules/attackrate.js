/* SOC with AI — Attack-Rate Arrival Bucketing (60s sparkline data feed)
 *
 * Pure, headless bucketing logic for the map-overlay "Attacks/s" sparkline.
 * The live threat map receives WS pushes of attacks; each push carries
 * timestamps that may be epoch-seconds or epoch-milliseconds and may
 * re-deliver seconds that were already counted. This window:
 *
 *   - normalizes seconds vs milliseconds timestamps before bucketing
 *   - watermarks each push so re-delivered arrivals are not double counted
 *   - rolls over to keep only the newest `windowSeconds` (default 60)
 *
 * Renderers read `.values()` to draw the sparkline; nothing here touches DOM.
 *
 * Exposed as window.AttackRateWindow (browser) and module.exports (node tests).
 */
(function (global) {
  'use strict';

  var WINDOW_SECONDS = 60;
  var MS_EPOCH_FLOOR = 1e11; // timestamps above this are epoch ms, not s

  /** Normalize a timestamp to epoch seconds; tolerates ms and numeric strings. */
  function toSeconds(ts) {
    if (typeof ts === 'string') ts = Number(ts);
    if (!isFinite(ts)) return NaN;
    if (Math.abs(ts) >= MS_EPOCH_FLOOR) ts = ts / 1000;
    return ts;
  }

  function floorSecond(ts) {
    var s = toSeconds(ts);
    if (isNaN(s)) return NaN;
    return Math.floor(s);
  }

  function AttackRateWindow(opts) {
    opts = opts || {};
    this.windowSeconds = opts.windowSeconds || WINDOW_SECONDS;
    this._buckets = new Map(); // second -> count
    this._watermark = null;    // newest second ever pushed (dedupe + rollover anchor)
  }

  /** Push one batch of arrivals (array of timestamps). Idempotent per second. */
  AttackRateWindow.prototype.push = function (timestamps) {
    if (!timestamps || !timestamps.length) return 0;
    var self = this;
    // Count arrivals per second BEFORE advancing the watermark so every
    // event in this push — including several sharing the newest second — counts.
    var fresh = new Map();
    var newest = null;
    timestamps.forEach(function (ts) {
      var sec = floorSecond(ts);
      if (isNaN(sec)) return;
      if (self._watermark !== null && sec <= self._watermark) return; // already counted
      fresh.set(sec, (fresh.get(sec) || 0) + 1);
      if (newest === null || sec > newest) newest = sec;
    });
    fresh.forEach(function (count, sec) {
      self._buckets.set(sec, (self._buckets.get(sec) || 0) + count);
    });
    if (newest !== null) this._watermark = newest;
    return this._rollover();
  };

  /** Directly record a single arrival (convenience for callers with no batch). */
  AttackRateWindow.prototype.record = function (ts) {
    return this.push([ts]);
  };

  /** Drop buckets older than the retained window anchored at the watermark. */
  AttackRateWindow.prototype._rollover = function () {
    if (this._watermark === null) return 0;
    var cutoff = this._watermark - this.windowSeconds + 1;
    var dropped = 0;
    var self = this;
    this._buckets.forEach(function (count, sec) {
      if (sec < cutoff) {
        dropped += count;
        self._buckets.delete(sec);
      }
    });
    return dropped;
  };

  /** Ascending [{second, count}] for the retained window. */
  AttackRateWindow.prototype.snapshot = function () {
    var out = [];
    this._buckets.forEach(function (count, sec) {
      out.push({ second: sec, count: count });
    });
    out.sort(function (a, b) { return a.second - b.second; });
    return out;
  };

  /** Ordered counts oldest->newest, padded to `padTo` entries if provided. */
  AttackRateWindow.prototype.values = function (padTo) {
    var vals = this.snapshot().map(function (b) { return b.count; });
    if (padTo && vals.length < padTo) {
      var zeros = new Array(padTo - vals.length).fill(0);
      vals = zeros.concat(vals);
    }
    return vals;
  };

  /**
   * Dense [{second, count}] window of the newest `padTo` seconds, newest at the
   * right edge, with a zero count for every second that saw no arrivals.
   *
   * Unlike `values()`, which right-aligns only the seconds that have buckets,
   * this places every count at the second it actually occurred, so quiet spells
   * show up as real gaps instead of being collapsed out of the series. Slot j
   * always names the second `watermark - (n - 1 - j)`.
   *
   * Renderers draw from this and read hovers back out of it, so a tooltip can
   * never describe a different second than the point under the cursor.
   * Returns [] before anything has been recorded (watermark unknown).
   */
  AttackRateWindow.prototype.slots = function (padTo) {
    if (this._watermark === null) return [];
    var n = padTo || this.windowSeconds;
    if (n <= 0) return [];
    var out = [];
    for (var j = 0; j < n; j++) {
      var sec = this._watermark - (n - 1 - j);
      out.push({ second: sec, count: this._buckets.get(sec) || 0 });
    }
    return out;
  };

  AttackRateWindow.prototype.total = function () {
    var sum = 0;
    this._buckets.forEach(function (c) { sum += c; });
    return sum;
  };

  /**
   * Trailing mean arrivals per second over the newest `windowSeconds`.
   *
   * Unlike `values()`, which is a per-second series for the sparkline, this is
   * a single smoothed rate so the overlay readout does not jump on every burst.
   *
   * It is anchored to `nowSeconds` (default: the wall clock) rather than to the
   * watermark, so the rate decays during a quiet spell instead of freezing at
   * the last burst. The divisor is the span actually covered — capped at
   * `windowSeconds` — so a window that has only been collecting for a few
   * seconds is not reported as though it had averaged over a full minute.
   */
  AttackRateWindow.prototype.averagePerSecond = function (nowSeconds) {
    var now = floorSecond(nowSeconds === undefined ? Date.now() : nowSeconds);
    if (isNaN(now)) return 0;
    var anchor = this._watermark === null ? now : Math.max(this._watermark, now);
    var cutoff = anchor - this.windowSeconds + 1;
    var total = 0;
    var oldest = null;
    var self = this;
    this._buckets.forEach(function (count, sec) {
      if (sec < cutoff) return;
      total += count;
      if (oldest === null || sec < oldest) oldest = sec;
    });
    if (oldest === null) return 0;
    var span = Math.min(self.windowSeconds, anchor - oldest + 1);
    return total / span;
  };

  AttackRateWindow.prototype.watermark = function () {
    return this._watermark;
  };

  AttackRateWindow.prototype.clear = function () {
    this._buckets.clear();
    this._watermark = null;
  };

  AttackRateWindow.toSeconds = toSeconds;

  // Export: browser global + CommonJS for node tests.
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { AttackRateWindow: AttackRateWindow };
  }
  if (global) global.AttackRateWindow = AttackRateWindow;
})(typeof window !== 'undefined' ? window : globalThis);
