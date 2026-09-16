/**
 * SOC with AI - Dashboard Initializer (Lightweight)
 *
 * Loads core module immediately, defers section modules via lazy-load.js.
 * Initial payload: ~2KB (was ~164KB).
 */
(function() {
  "use strict";

  function loadScript(src, callback) {
    var s = document.createElement("script");
    s.src = src + "?v=" + Date.now();
    if (callback) {
      s.onload = callback;
      s.onerror = function() { console.error("[SOC] Failed to load: " + src); };
    }
    document.head.appendChild(s);
  }

  // 0. Service worker — registered EAGERLY, deliberately not from the lazy
  //    footer fragment. Offline support (app shell + action outbox) must exist
  //    from first paint: if registration waits for the analyst to scroll to the
  //    footer, a network drop before that point loses every response action.
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").then(function(reg) {
      console.log("[SOC] Service worker registered, scope:", reg.scope);
      reg.addEventListener("updatefound", function() {
        var nw = reg.installing;
        if (!nw) return;
        nw.addEventListener("statechange", function() {
          if (nw.state === "activated") console.log("[SOC] New service worker activated");
        });
      });
    }).catch(function(err) {
      console.log("[SOC] Service worker registration failed:", err);
    });
  }

  // Offline banner is a lazy footer element, so guard for its absence.
  window.addEventListener("online", function() {
    var b = document.getElementById("offline-banner");
    if (b) b.style.display = "none";
  });
  window.addEventListener("offline", function() {
    var b = document.getElementById("offline-banner");
    if (b) b.style.display = "block";
  });

  // 1. Load shared utilities (offline outbox + pending-sync badge), then core
  //    (auth, fetch, setText, theme, search, toast).
  loadScript("/static/modules/utils.js", function() {
    console.log("[SOC] Utils module loaded");
  });
  loadScript("/static/modules/core.js", function() {
    console.log("[SOC] Core module loaded");

    // 2. Load watchdog (network admin is above the fold)
    loadScript("/static/modules/watchdog.js", function() {
      console.log("[SOC] Watchdog module loaded");

      // 3. Load UI last (reports, command palette, notifications, metrics)
      loadScript("/static/modules/ui.js", function() {
        console.log("[SOC] UI module loaded");
        // Signal loading complete
        if (typeof window._hideLoading === "function") {
          window._hideLoading();
        }
      });
    });

    // 4. SSR data: apply pre-loaded state immediately
    var ssr = window.__SSR_DATA__ || {};
    var ssrWd = ssr.watchdog || {};
    if (ssrWd.running) {
      setTimeout(function() {
        var el = document.getElementById("watchdog-status");
        if (el) {
          el.textContent = "RUNNING (" + (ssrWd.mode || "demo") + ")";
          el.style.background = "var(--success)";
        }
        var pps = document.getElementById("watchdog-pps");
        if (pps) pps.textContent = ssrWd.packets_per_second || "0";
        var pkts = document.getElementById("watchdog-packets");
        if (pkts) pkts.textContent = ssrWd.total_packets || "0";
        var devs = document.getElementById("watchdog-devices");
        if (devs) devs.textContent = ssrWd.devices || "0";
      }, 100);
    }
    var ssrAlerts = ssr.alerts || {};
    if (ssrAlerts.total > 0) {
      setTimeout(function() {
        var el;
        el = document.getElementById("s-total");
        if (el) el.textContent = ssrAlerts.total;
        el = document.getElementById("s-critical");
        if (el) el.textContent = ssrAlerts.critical;
        el = document.getElementById("s-high");
        if (el) el.textContent = ssrAlerts.high;
        el = document.getElementById("s-medium");
        if (el) el.textContent = ssrAlerts.medium;
        el = document.getElementById("s-low");
        if (el) el.textContent = ssrAlerts.low;
      }, 100);
    }
  });
})();
