/* SOC with AI — Map-overlay "Attacks/s" Readout
 *
 * Owns the single number shown next to the threat map: a trailing 60s mean
 * arrivals-per-second, not the newest second's count. One burst therefore
 * cannot spike the readout, and the value decays on its own once the attacks
 * stop instead of freezing at the last burst.
 *
 * The DOM target (#map-pps) is resolved through an injected `document`, so the
 * whole points -> window -> element path can be exercised headlessly with a
 * stubbed element — no browser, no global document required.
 *
 * The arrival bucketing itself lives in attackrate.js (AttackRateWindow); this
 * module only decides which map points count and where the result is written.
 *
 * Exposed as window.AttackRateReadout (browser) and module.exports (node tests).
 */
(function (global) {
  'use strict';

  var DEFAULT_WINDOW_SECONDS = 60;
  var DEFAULT_ELEMENT_ID = 'map-pps';

  /** Prefer an explicitly injected document, then the host global's. */
  function resolveDocument(opts, host) {
    if (opts && opts.document) return opts.document;
    if (host && host.document) return host.document;
    if (typeof document !== 'undefined') return document;
    return null;
  }

  /**
   * @param {object}   [opts]
   * @param {Function} [opts.AttackRateWindow] constructor to inject (defaults to
   *                                           the window.AttackRateWindow global)
   * @param {object}   [opts.window]           pre-built rate window
   * @param {object}   [opts.document]         document-like target ({getElementById})
   * @param {string}   [opts.elementId]        element to write (default 'map-pps')
   * @param {number}   [opts.windowSeconds]    trailing window (default 60)
   */
  function AttackRateReadout(opts) {
    opts = opts || {};
    this.windowSeconds = opts.windowSeconds || DEFAULT_WINDOW_SECONDS;
    this.elementId = opts.elementId || DEFAULT_ELEMENT_ID;
    this.document = resolveDocument(opts, global);
    if (opts.window) {
      this.window = opts.window;
    } else {
      var ARW = opts.AttackRateWindow || (global && global.AttackRateWindow);
      if (typeof ARW !== 'function') {
        throw new Error('AttackRateReadout requires AttackRateWindow');
      }
      this.window = new ARW({ windowSeconds: this.windowSeconds });
    }
  }

  /**
   * Feed one map-point snapshot into the trailing window.
   *
   * Only suspicious points carry attack traffic, so non-suspicious ones are
   * skipped here rather than by every caller. Points without a timestamp fall
   * back to the wall clock, matching how the heatmap payload is produced.
   *
   * @returns {number} arrivals the window actually counted — re-delivered
   *   seconds add nothing, so a repeated poll returns 0
   */
  AttackRateReadout.prototype.record = function (points) {
    if (!points || !points.length) return 0;
    var arrivals = [];
    for (var i = 0; i < points.length; i++) {
      var p = points[i];
      if (!p || !p.is_suspicious) continue;
      var ts = (p.timestamp === undefined || p.timestamp === null)
        ? Date.now() / 1000
        : p.timestamp;
      arrivals.push(ts);
    }
    if (!arrivals.length) return 0;
    // push() reports only what it rolled off the back of the window, so the
    // accepted count is the change in total plus whatever aged out with it.
    var before = this.window.total();
    var dropped = this.window.push(arrivals);
    return this.window.total() - before + dropped;
  };

  /** The trailing mean arrivals/second, anchored to `nowSeconds` (wall clock by default). */
  AttackRateReadout.prototype.rate = function (nowSeconds) {
    return this.window.averagePerSecond(nowSeconds);
  };

  /** The #map-pps element, or null when there is no document/target to write to. */
  AttackRateReadout.prototype.element = function () {
    var doc = this.document;
    if (!doc || typeof doc.getElementById !== 'function') return null;
    return doc.getElementById(this.elementId);
  };

  /**
   * Write the trailing average into #map-pps, formatted to one decimal place
   * (the readout's display contract — "0.0", "5.5", …).
   *
   * Returns the rate that was shown so a caller can reuse it, or null when the
   * overlay is not on the page (loading the map fragment is optional).
   */
  AttackRateReadout.prototype.render = function (nowSeconds) {
    var el = this.element();
    if (!el) return null;
    var rate = this.rate(nowSeconds);
    el.textContent = rate.toFixed(1);
    return rate;
  };

  /** Drop every recorded arrival (e.g. a fresh demo dataset). */
  AttackRateReadout.prototype.clear = function () {
    this.window.clear();
  };

  AttackRateReadout.DEFAULT_ELEMENT_ID = DEFAULT_ELEMENT_ID;
  AttackRateReadout.DEFAULT_WINDOW_SECONDS = DEFAULT_WINDOW_SECONDS;

  // Export: browser global + CommonJS for node tests.
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { AttackRateReadout: AttackRateReadout };
  }
  if (global) global.AttackRateReadout = AttackRateReadout;
})(typeof window !== 'undefined' ? window : globalThis);
