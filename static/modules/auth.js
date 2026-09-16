/* Auth interceptors and fetch helpers.
 *
 * - Global fetch wrapper re-sends session cookies on /api/ requests.
 * - CSRF wrapper injects X-CSRF-Token from the csrf_token cookie on state-changing verbs.
 * - authFetch() is the CSRF-aware fetch used by login/feedback/actions.
 */

/* Global Auth Fix: Always send session cookies with fetch for /api/* */
var _origFetch = window.fetch;
window.fetch = function(url, opts) {
  opts = opts || {};
  if (typeof url === 'string' && url.indexOf('/api/') === 0) {
    opts.credentials = 'include';
  }
  return _origFetch.call(window, url, opts);
};

/* CSRF protection: inject X-CSRF-Token header into all state-changing requests */
(function() {
  var origFetch = window.fetch;
  window.fetch = function(url, opts) {
    opts = opts || {};
    var method = (opts.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
      var csrfToken = (document.cookie.match(/csrf_token=([^;]+)/) || [])[1];
      if (csrfToken) {
        opts.headers = Object.assign({'X-CSRF-Token': csrfToken}, opts.headers || {});
      }
    }
    opts.credentials = opts.credentials || 'include';
    return origFetch.call(this, url, opts);
  };
})();

function authHeaders() {
  // Cookie-based auth: include credentials to send the session cookie.
  return {credentials: 'include'};
}

function authFetch(url, opts) {
  // Include CSRF token from cookie for POST/PUT/PATCH requests
  opts = opts || {};
  var method = (opts.method || 'GET').toUpperCase();
  if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
    var csrfCookie = document.cookie.split(';').map(function(c) { return c.trim(); }).find(function(c) { return c.startsWith('csrf_token='); });
    if (csrfCookie) {
      var csrfToken = csrfCookie.split('=')[1];
      opts.headers = opts.headers || {};
      opts.headers['X-CSRF-Token'] = csrfToken;
    }
  }
  return fetch(url, opts);
}
