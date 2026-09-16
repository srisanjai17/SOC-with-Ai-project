/* SOC with AI — SVG Sparkline Renderer
 *
 * Pure, headless polyline generator for the 60s attack-rate sparklines.
 * Consumes a series of counts — e.g. AttackRateWindow.values() — and
 * returns polyline `points` coordinates (or full <polyline> markup) with
 * the max value scaled to the top of the box and zero on the baseline.
 *
 * No DOM dependency: renderers read `.points()` / `.polyline()` and inject
 * the result themselves. Exposed as window.Sparkline (browser) and
 * module.exports (node tests).
 */
(function (global) {
  'use strict';

  var DEFAULT_WIDTH = 90;
  var DEFAULT_HEIGHT = 22;
  var DEFAULT_PAD = 2;

  /** Normalize opts with defaults; `pad` accepts 0 so only null/undefined fall back. */
  function optsWithDefaults(opts) {
    opts = opts || {};
    return {
      width: opts.width || DEFAULT_WIDTH,
      height: opts.height || DEFAULT_HEIGHT,
      pad: opts.pad != null ? opts.pad : DEFAULT_PAD,
    };
  }

  /**
   * Build the polyline `points` string for a series of values.
   *
   * Scaling: the largest value sits at y = height - pad (top), zero at
   * y = height - pad (baseline). X coordinates spread evenly across the
   * width; a single value centers itself. Returns '' for empty input.
   * Output is deterministic and rounded to 1 decimal place.
   */
  function points(values, opts) {
    if (!values || !values.length) return '';
    var o = optsWithDefaults(opts);
    var max = 1;
    for (var i = 0; i < values.length; i++) {
      if (values[i] > max) max = values[i];
    }
    var range = o.height - o.pad * 2;
    var colW = values.length > 1 ? o.width / (values.length - 1) : o.width;
    var out = [];
    for (var j = 0; j < values.length; j++) {
      var x = values.length > 1 ? j * colW : colW / 2;
      var y = o.height - o.pad - (values[j] / max) * range;
      out.push(x.toFixed(1) + ',' + y.toFixed(1));
    }
    return out.join(' ');
  }

  /**
   * Full <polyline> markup (points + stroke styling), ready for innerHTML.
   * Returns '' for empty input.
   */
  function polyline(values, opts) {
    var pts = points(values, opts);
    if (!pts) return '';
    opts = opts || {};
    var stroke = opts.stroke || '#ef4444';
    var strokeWidth = opts.strokeWidth != null ? opts.strokeWidth : 1.5;
    return '<polyline fill="none" stroke="' + stroke + '" stroke-width="' + strokeWidth + '" points="' + pts + '"/>';
  }

  var Sparkline = { points: points, polyline: polyline };

  // Export: browser global + CommonJS for node tests.
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { Sparkline: Sparkline };
  }
  if (global) global.Sparkline = Sparkline;
})(typeof window !== 'undefined' ? window : globalThis);