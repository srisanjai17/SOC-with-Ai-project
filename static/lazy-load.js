/* Lazy-load dashboard sections on scroll via IntersectionObserver */
(function() {
  'use strict';

  var loaded = {};
  var loading = {};
  var totalFragments = 0;
  var loadedCount = 0;

  function updateLoadingProgress(name) {
    loadedCount++;
    var statusEl = document.getElementById('loading-status');
    var barEl = document.getElementById('loading-bar');
    var pctEl = document.getElementById('loading-pct');
    var pct = Math.min(95, 60 + Math.round((loadedCount / totalFragments) * 35));
    if (barEl) barEl.style.width = pct + '%';
    if (pctEl) pctEl.textContent = pct + '%';
    if (statusEl) statusEl.textContent = 'Loading ' + name.replace(/-/g, ' ') + '... (' + loadedCount + '/' + totalFragments + ')';
  }

  function loadFragment(name, container) {
    if (loaded[name] || loading[name]) return;
    loading[name] = true;

    fetch('/api/dashboard/fragment/' + name)
      .then(function(r) {
        if (!r.ok) throw new Error('Fragment load failed: ' + r.status);
        return r.text();
      })
      .then(function(html) {
        container.innerHTML = html;
        loaded[name] = true;
        loading[name] = false;
        container.classList.add('lazy-loaded');

        updateLoadingProgress(name);

        // Re-run any inline scripts in the fragment
        var scripts = container.querySelectorAll('script');
        for (var i = 0; i < scripts.length; i++) {
          var s = document.createElement('script');
          s.textContent = scripts[i].textContent;
          document.body.appendChild(s);
        }

        // Dispatch event for dashboard.js to pick up new elements
        document.dispatchEvent(new CustomEvent('fragment-loaded', { detail: { name: name } }));
      })
      .catch(function(err) {
        loading[name] = false;
        console.warn('[LazyLoad] Failed to load ' + name + ':', err);
      });
  }

  function init() {
    var sections = document.querySelectorAll('.lazy-section');
    totalFragments = sections.length;
    if (!totalFragments) return;

    if ('IntersectionObserver' in window) {
      var observer = new IntersectionObserver(function(entries) {
        for (var i = 0; i < entries.length; i++) {
          if (entries[i].isIntersecting) {
            var el = entries[i].target;
            var name = el.getAttribute('data-fragment');
            if (name) loadFragment(name, el);
            observer.unobserve(el);
          }
        }
      }, { rootMargin: '200px' }); // Start loading 200px before visible

      for (var j = 0; j < sections.length; j++) {
        observer.observe(sections[j]);
      }
    } else {
      // Fallback: load all immediately
      for (var k = 0; k < sections.length; k++) {
        var name = sections[k].getAttribute('data-fragment');
        if (name) loadFragment(name, sections[k]);
      }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
