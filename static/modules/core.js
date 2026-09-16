/* Global Auth Fix: Always send session cookies with fetch */
var _origFetch = window.fetch;
window.fetch = function(url, opts) {
 opts = opts || {};
 if (typeof url === 'string' && url.indexOf('/api/') === 0) {
 opts.credentials = 'include';
 }
 return _origFetch.call(window, url, opts);
};

/* Global Utility: setText helper */
function setText(id, value) {
 var el = document.getElementById(id);
 if (el) el.textContent = value;
}

/* Offline-Aware Fetch Wrapper */
var _isOffline = !navigator.onLine;
window.addEventListener('online', function() { _isOffline = false; });
window.addEventListener('offline', function() { _isOffline = true; });

var _apiCache = {};
var _pendingRequests = [];

window.addEventListener('online', function() {
 while (_pendingRequests.length > 0) {
 var pending = _pendingRequests.shift();
 fetch(pending.url, pending.options).then(function(r) {
 if (pending.resolve) pending.resolve(r);
 }).catch(function() {
 _pendingRequests.push(pending);
 });
 }
});

function offlineFetch(url, options) {
 options = options || {};
 var method = (options.method || 'GET').toUpperCase();
 if (method !== 'GET' && _isOffline) {
 return new Promise(function(resolve) {
 _pendingRequests.push({ url: url, options: options, resolve: resolve });
 resolve({ ok: false, status: 0, json: function() { return Promise.resolve({ offline: true }); } });
 });
 }
 return fetch(url, options).then(function(response) {
 if (method === 'GET' && response.ok) {
 response.clone().text().then(function(text) {
 _apiCache[url] = { body: text, timestamp: Date.now() };
 });
 }
 return response;
 }).catch(function(err) {
 if (method === 'GET' && _apiCache[url]) {
 var cached = _apiCache[url];
 console.log('[Offline] Serving from cache:', url);
 return new Response(cached.body, {
 status: 200,
 headers: { 'Content-Type': 'application/json', 'X-Served-From': 'cache' },
 });
 }
 throw err;
 });
}
window.offlineFetch = offlineFetch;

/* Performance Utilities */
function debounce(fn, ms) {
 var timer;
 return function() {
 var args = arguments;
 var ctx = this;
 clearTimeout(timer);
 timer = setTimeout(function() { fn.apply(ctx, args); }, ms);
 };
}
function throttle(fn, ms) {
 var last = 0;
 return function() {
 var now = Date.now();
 if (now - last >= ms) { last = now; fn.apply(this, arguments); }
 };
}
var cachedElements = {};
function getCachedEl(sel) {
 if (!cachedElements[sel]) cachedElements[sel] = document.querySelector(sel);
 return cachedElements[sel];
}

/* Theme Toggle */
function toggleTheme() {
 document.body.classList.toggle('light');
 const isLight = document.body.classList.contains('light');
 localStorage.setItem('soc-theme', isLight ? 'light' : 'dark');
 document.querySelector('meta[name="theme-color"]').content = isLight ? '#ffffff' : '#0f1117';
}
(function initTheme() {
 const saved = localStorage.getItem('soc-theme');
 if (saved === 'light') document.body.classList.add('light');
})();

/* Search */
var searchAlerts = debounce(function(query) {
 var q = query.toLowerCase().trim();
 var cards = document.querySelectorAll('.alert-card');
 var len = cards.length;
 for (var i = 0; i < len; i++) {
 if (!q) { cards[i].style.display = ''; continue; }
 cards[i].style.display = cards[i].textContent.toLowerCase().includes(q) ? '' : 'none';
 }
}, 150);

/* Toast */
function showToast(msg, durationOrType, durationOverride) {
 // Support showToast(msg, type, duration) or showToast(msg, duration)
 var duration = 3000;
 var color = '';
 if (typeof durationOrType === 'string') {
 var typeColors = {info:'#3b82f6', success:'#22c55e', warning:'#f59e0b', danger:'#ef4444', error:'#ef4444'};
 color = typeColors[durationOrType] || '';
 duration = durationOverride || 4000;
 } else {
 duration = durationOrType || 3000;
 }
 const t = document.getElementById('toast');
 if (!t) return;
 t.textContent = msg;
 if (color) { t.style.color = color; t.style.borderColor = color; }
 t.classList.add('show');
 setTimeout(function() { t.classList.remove('show'); if (color) { t.style.color = ''; t.style.borderColor = ''; } }, duration);
}

/* Scroll Animations */
function initScrollAnimations() {
 var targets = document.querySelectorAll('.about-card,.testimonial-card,.sidebar-card,.hero-badge,.hero-actions,.footer-cta,.showcase-metric,.feature-card,.before-after-card,.arch-node');
 targets.forEach(function(el) { el.classList.add('fade-in'); });
 if (!('IntersectionObserver' in window)) {
 targets.forEach(function(el) { el.classList.add('visible'); });
 return;
 }
 var obs = new IntersectionObserver(function(entries) {
 entries.forEach(function(e) {
 if (e.isIntersecting) { e.target.classList.add('visible'); obs.unobserve(e.target); }
 });
 }, { threshold: 0.15 });
 targets.forEach(function(el) { obs.observe(el); });
}
document.addEventListener('DOMContentLoaded', initScrollAnimations);

/* Back to Top Button */
(function() {
 var btn = document.getElementById('back-to-top');
 if (!btn) return;
 var ticking = false;
 window.addEventListener('scroll', throttle(function() {
 if (!ticking) {
 requestAnimationFrame(function() {
 btn.classList.toggle('visible', window.scrollY > 400);
 ticking = false;
 });
 ticking = true;
 }
 }, 100));
})();

/* Keyboard Navigation */
document.addEventListener('keydown', function(e) {
 // Detect keyboard navigation (Tab key)
 if (e.key === 'Tab') document.body.classList.add('keyboard-nav');
 // Cmd/Ctrl + K = focus search
 if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
 e.preventDefault();
 var search = document.getElementById('alert-search');
 if (search) { search.focus(); search.select(); }
 }
 // Escape = close chat panel
 if (e.key === 'Escape') {
 var chat = document.getElementById('chat-panel');
 if (chat && chat.classList.contains('open')) toggleChat();
 }
 // / = focus search (like Google)
 if (e.key === '/' && !['INPUT','TEXTAREA'].includes(document.activeElement.tagName)) {
 e.preventDefault();
 var s = document.getElementById('alert-search');
 if (s) s.focus();
 }
});
document.addEventListener('mousedown', function() {
 document.body.classList.remove('keyboard-nav');
});

let allResults = [];
 let feedbackCount = 0;

 async function loadDemo() {
 const demoAlerts = getDemoAlerts();
 const resp = await fetch('/api/triage', {
 method: 'POST', headers: {'Content-Type':'application/json'},
 body: JSON.stringify(demoAlerts),
 });
 const data = await resp.json();
 allResults = data.results || [];
 renderResults(allResults);
 renderStats(data);
 loadFeedbackMetrics();
 loadScorerStats();
 loadIntegrationHealth();
 loadAutomatedResponse();
 loadCompliance();
 }

 async function load10k() {
 const list = document.getElementById('alert-list');
 list.innerHTML = '<div class="empty-state"><div class="icon">Generating 10,000 alerts...</div><p>The AI triage pipeline is processing a full overnight SOC batch. This may take a moment.</p></div>';
 const resp = await fetch('/api/triage-10k', { method: 'POST' });
 const data = await resp.json();
 allResults = data.results || [];
 renderResults(allResults);
 // Update stats with 10k data
 const s = data.action_distribution || {};
 document.getElementById('s-total').textContent = data.total_alerts_received || 0;
 document.getElementById('s-kept').textContent = data.after_filtering || 0;
 document.getElementById('s-suppressed').textContent = (data.total_alerts_received || 0) - (data.after_filtering || 0);
 document.getElementById('s-groups').textContent = data.correlated_groups || 0;
 document.getElementById('s-escalate').textContent = s.escalate || 0;
 document.getElementById('s-investigate').textContent = s.investigate || 0;
 document.getElementById('s-monitor').textContent = s.monitor || 0;
 // Show generation stats in a banner
 const banner = document.createElement('div');
 banner.style.cssText = 'background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:0.6rem 1rem;margin-bottom:0.75rem;font-size:0.75rem;color:var(--text-muted)';
 banner.innerHTML = `<strong style="color:var(--success)">10k Scenario Complete</strong> — Generated ${data.total_alerts_received?.toLocaleString()} alerts in ${data.generation_time}s, triaged in ${data.triage_time}s (${data.alerts_per_second} alerts/sec). Suppressed ${((data.total_alerts_received - data.after_filtering) / data.total_alerts_received * 100).toFixed(1)}% as noise.`;
 list.insertBefore(banner, list.firstChild);
 loadFeedbackMetrics();
 loadScorerStats();
 loadIntegrationHealth();
 }

 function renderStats(data) {
 const s = data.action_distribution || {};
 document.getElementById('s-total').textContent = data.total_alerts_received || 0;
 document.getElementById('s-kept').textContent = data.after_filtering || 0;
 document.getElementById('s-suppressed').textContent = data.suppressed?.suppressed || 0;
 document.getElementById('s-groups').textContent = data.correlated_groups || 0;
 document.getElementById('s-escalate').textContent = s.escalate || 0;
 document.getElementById('s-investigate').textContent = s.investigate || 0;
 document.getElementById('s-monitor').textContent = s.monitor || 0;
 }

 function renderResults(results) {
 const list = document.getElementById('alert-list');
 if (!results.length) {
 list.innerHTML = '<div class="empty-state"><div class="icon">No alerts</div><p>No results to display.</p></div>';
 return;
 }
 list.innerHTML = results.map((r,i) => {
 const action = r.action;
 const s = r.priority;
 const sc = s.composite >= 7 ? 'critical' : s.composite >= 4 ? 'high' : s.composite >= 2 ? 'medium' : 'low';
 const ex = r.explanation || {};

 // Factor breakdown bar
 const factors = [
 { label: 'Threat', val: s.threat_score, color: '#ff4757' },
 { label: 'Asset', val: s.asset_score, color: '#ff7f50' },
 { label: 'Confidence', val: s.confidence_score, color: '#5f5fc4' },
 { label: 'Correlation', val: s.correlation_score, color: '#70a1ff' },
 { label: 'Temporal', val: s.temporal_score, color: '#ffa502' },
];
 const factorBars = factors.map(f => `
 <div class="factor-row">
 <span class="factor-label">${f.label}</span>
 <div class="factor-bar-bg"><div class="factor-bar-fill" style="width:${f.val*100}%;background:${f.color}"></div></div>
 <span class="factor-val">${(f.val*100).toFixed(0)}%</span>
 </div>
 `).join('');

 const recs = (ex.recommended_actions||[]).map(a=>`<li>${esc(a)}</li>`).join('');

 return `
 <div class="alert-card ${action}" data-action="${action}" onclick="this.classList.toggle('expanded')">
 <div><span class="severity-badge ${sc}">${sc}</span></div>
 <div class="alert-body">
 <div class="alert-title">${esc(ex.summary || r.alert_id)}</div>
 <div class="alert-meta">
 ${r.group_id ? `<span>Group: ${r.group_id}</span>` : ''}
 ${ex.mitre_mapping ? `<span>MITRE: ${ex.mitre_mapping}</span>` : ''}
 </div>
 <div class="alert-explanation">
 ${(ex.reasoning||'').split('\\n\\n').map(p=>`<p style="margin-bottom:0.5rem">${esc(p)}</p>`).join('')}
 <div class="factor-bars">${factorBars}</div>
 ${renderSHAPWaterfall(r)}
 ${renderLIME(r)}
 ${renderConfidenceBreakdown(r)}
 ${recs ? `<div class="recommended"><h4>Recommended Actions</h4><ul>${recs}</ul></div>` : ''}
 <div class="feedback-row">
 <button class="fb-btn tp" onclick="event.stopPropagation();submitFeedback('${r.alert_id}',true,this)" title="Mark as True Positive">True Positive</button>
 <button class="fb-btn fp" onclick="event.stopPropagation();submitFeedback('${r.alert_id}',false,this)" title="Mark as False Positive">False Positive</button>
 </div>
 <div class="fb-status" id="fb-${r.alert_id}"></div>
 </div>
 </div>
 <div class="alert-actions-col">
 <div class="score-pill ${sc}">${s.composite.toFixed(1)}/10</div>
 <div class="action-badge ${action}">${action}</div>
 <div style="display:flex;gap:3px;margin-top:4px;flex-wrap:wrap">
 <button onclick="event.stopPropagation();alertAction('${r.alert_id}','escalate',this)" style="font-size:0.5rem;padding:2px 6px;background:#ef4444;color:#fff;border:none;border-radius:3px;cursor:pointer">Escalate</button>
 <button onclick="event.stopPropagation();alertAction('${r.alert_id}','investigate',this)" style="font-size:0.5rem;padding:2px 6px;background:#6366f1;color:#fff;border:none;border-radius:3px;cursor:pointer">Investigate</button>
 <button onclick="event.stopPropagation();alertAction('${r.alert_id}','suppress',this)" style="font-size:0.5rem;padding:2px 6px;background:#6b7280;color:#fff;border:none;border-radius:3px;cursor:pointer">Suppress</button>
 <button onclick="event.stopPropagation();alertAction('${r.alert_id}','monitor',this)" style="font-size:0.5rem;padding:2px 6px;background:#10b981;color:#fff;border:none;border-radius:3px;cursor:pointer">Monitor</button>
 </div>
 </div>
 </div>`;
 }).join('');
 updateSeverityChart();
 }  window.alertAction = function(alertId, action, btnEl) {
    var payload = { alert_id: alertId, is_true_positive: action === 'escalate' || action === 'investigate', analyst_id: 'analyst', note: action, composite_score: 5.0 };

    // Offline: queue the triage action so it syncs when the link returns.
    if (!navigator.onLine && typeof window.queueOfflineAction === 'function') {
      window.queueOfflineAction('/api/feedback/standalone', payload);
      btnEl.textContent = 'Queued';
      showToast(action.charAt(0).toUpperCase() + action.slice(1) + ' queued for sync', 'warn');
      return;
    }

    btnEl.disabled = true;
    btnEl.textContent = action.charAt(0).toUpperCase();
    // Record the action locally for analyst workflow
    authFetch('/api/feedback/standalone', {
      method: 'POST', headers: {'Content-Type': 'application/json', credentials: 'include'},
      body: JSON.stringify(payload)
    }).then(function(r) { return r.json(); }).then(function(d) {
 btnEl.textContent = action === 'escalate' ? 'Esc' : action === 'investigate' ? 'Inv' : action === 'suppress' ? 'Sup' : 'Mon';
 btnEl.style.background = action === 'escalate' ? '#dc2626' : action === 'investigate' ? '#4f46e5' : action === 'suppress' ? '#374151' : '#059669';
 showToast(action.charAt(0).toUpperCase() + action.slice(1) + ' recorded for alert');
 if (d.trust) updateTrustPanel(d.trust);
 loadFeedbackMetrics();
 }).catch(function() { btnEl.textContent = action.charAt(0).toUpperCase(); btnEl.disabled = false; });
 };

 async function submitFeedback(alertId, isTP, btnEl) {    const note = '';
    // Find the alert's composite score for trust tracking
    const alertResult = allResults.find(r => r.alert_id === alertId);
    const compositeScore = alertResult?.priority?.composite || 5.0;
    const payload = { alert_id: alertId, is_true_positive: isTP, analyst_id: 'analyst', note, composite_score: compositeScore };

    // Offline: persist the verdict so it is delivered once the link returns.
    if (!navigator.onLine && typeof window.queueOfflineAction === 'function') {
      window.queueOfflineAction('/api/feedback/standalone', payload);
      btnEl.classList.add('queued');
      btnEl.textContent = 'Queued';
      showToast('Offline — verdict queued for sync', 'warn');
      return;
    }

    btnEl.disabled = true;
    btnEl.textContent = 'Saving...';
    try {
      const resp = await authFetch('/api/feedback/standalone', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify(payload),
      });
 const data = await resp.json();
 if (data.status === 'feedback_recorded') {
 btnEl.classList.add('submitted');
 btnEl.textContent = isTP ? ' TP' : ' FP';
 const fbEl = document.getElementById('fb-'+alertId);
 if (fbEl) {
 const rl = data.rl_learning || {};
 const trust = data.trust || {};
 let msg = 'Feedback recorded — ' + (isTP ? 'True Positive' : 'False Positive');
 if (trust.trust_score != null) msg += '. Trust: ' + trust.trust_score.toFixed(0) + '/100';
 if (rl.recent_accuracy != null) msg += '. RL accuracy: ' + ((rl.recent_accuracy)*100).toFixed(0) + '%';
 fbEl.textContent = msg;
 fbEl.style.color = 'var(--success)';
 }
 feedbackCount++;
 document.getElementById('s-feedback').textContent = feedbackCount;
 loadFeedbackMetrics();
 loadScorerStats();
 showToast(isTP ? 'True Positive recorded' : 'False Positive recorded');
 } else {
 btnEl.textContent = 'Error';
 showToast('Error: ' + (data.error || 'Feedback failed'));
 }
 } catch(e) {
 btnEl.textContent = 'Error';
 showToast('Network error');
 }
 }

 async function loadFeedbackMetrics() {
 try {
 const resp = await fetch('/api/feedback-metrics');
 const m = await resp.json();
 if (m.total_feedback > 0) {
 document.getElementById('fb-accuracy').textContent = (m.overall_accuracy*100).toFixed(1)+'%';
 document.getElementById('fb-accuracy').style.color = m.overall_accuracy > 0.7 ? 'var(--success)' : 'var(--medium)';
 document.getElementById('fb-total').textContent = m.total_feedback;
 document.getElementById('fb-tp').textContent = m.true_positives;
 document.getElementById('fb-fp').textContent = m.false_positives;
 if (m.recent_accuracy_50 != null) document.getElementById('fb-recent').textContent = (m.recent_accuracy_50*100).toFixed(1)+'%';
 if (m.improvement_signal != null) {
 const imp = m.improvement_signal;
 document.getElementById('fb-improve').textContent = (imp >= 0 ? '+' : '') + (imp*100).toFixed(1) + '%';
 document.getElementById('fb-improve').className = 'metric-value ' + (imp >= 0 ? 'good' : 'bad');
 }
 }
 } catch(e){}
 }

 // Trust panel updater — called from feedback responses
 function updateTrustPanel(trust) {
 if (!trust) return;
 const tsVal = document.getElementById('trust-score-value');
 const tsLabel = document.getElementById('trust-score-label');
 const tsBar = document.getElementById('trust-score-bar');
 if (tsVal && trust.trust_score != null) {
 tsVal.textContent = trust.trust_score.toFixed(0);
 tsLabel.textContent = trust.trust_label || trust.trust_level || '';
 tsBar.style.width = trust.trust_score + '%';
 if (trust.trust_level === 'high') tsVal.style.color = 'var(--success)';
 else if (trust.trust_level === 'moderate') tsVal.style.color = 'var(--accent-light)';
 else if (trust.trust_level === 'developing') tsVal.style.color = 'var(--high)';
 else tsVal.style.color = 'var(--critical)';
 }
 const eq = trust.explanation_quality || {};
 const aggEl = document.getElementById('trust-agreement');
 if (aggEl) aggEl.textContent = eq.agreement_rate != null ? (eq.agreement_rate*100).toFixed(0)+'%' : '--';
 const qualEl = document.getElementById('trust-quality');
 if (qualEl) qualEl.textContent = eq.quality_score != null ? (eq.quality_score*100).toFixed(0)+'%' : '--';
 const calEl = document.getElementById('trust-calibration');
 if (calEl) calEl.textContent = eq.calibration_error != null ? (eq.calibration_error*100).toFixed(1)+'%' : '--';
 const fbEl = document.getElementById('trust-feedback-count');
 if (fbEl) fbEl.textContent = trust.total_feedback || 0;
 const stEl = document.getElementById('trust-streak');
 if (stEl) stEl.textContent = trust.consecutive_agreements || 0;
 // Also update KPI header
 const kpi = document.getElementById('kpi-trust');
 if (kpi) kpi.textContent = (trust.trust_score || 0).toFixed(0) + '/100';
 }

 // Automated Response & Firewall status
 async function loadAutomatedResponse() {
 try {
 const [blockedResp, actionsResp, rulesResp] = await Promise.all([
 fetch('/api/firewall/rules').then(function(r){return r.json();}).catch(function(){return {};}),
 fetch('/api/pipeline/responses').then(function(r){return r.json();}).catch(function(){return {};}),
 fetch('/api/soar').then(function(r){return r.json();}).catch(function(){return {rules:[]};})
]);
 // Blocked IPs count
 var blocked = blockedResp.blocked || blockedResp.blocked_ips || [];
 var blockedCount = Array.isArray(blocked) ? blocked.length : Object.keys(blocked).length;
 var el1 = document.getElementById('ar-blocked');
 if (el1) el1.textContent = blockedCount;
 // Quarantined devices
 var quarantined = 0;
 if (Array.isArray(blocked)) blocked.forEach(function(b) { if (b.status === 'quarantined' || b.quarantined) quarantined++; });
 var el2 = document.getElementById('ar-quarantined');
 if (el2) el2.textContent = quarantined;
 // Firewall rules
 var rules = rulesResp.rules || [];
 var el3 = document.getElementById('ar-rules');
 if (el3) el3.textContent = rules.length || blockedCount;
 // Response actions
 var actions = actionsResp.actions || actionsResp.events || [];
 var el4 = document.getElementById('ar-actions');
 if (el4) el4.textContent = actions.length;
 // Log entries
 var logEl = document.getElementById('ar-log');
 if (logEl && actions.length) {
 logEl.innerHTML = actions.slice(-8).map(function(a) {
 var color = a.action === 'block_ip' ? 'var(--danger)' : a.action === 'quarantine' ? '#f97316' : 'var(--info)';
 return '<div style="padding:2px 4px;border-bottom:1px solid var(--border);color:' + color + '"><span style="color:var(--muted)">' + (a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : '') + '</span> ' + (a.action || a.type || '?') + ' ' + (a.target || a.ip || '') + '</div>';
 }).join('');
 } else if (logEl && blockedCount > 0 && Array.isArray(blocked)) {
 logEl.innerHTML = blocked.slice(-8).map(function(b) {
 return '<div style="padding:2px 4px;border-bottom:1px solid var(--border);color:var(--danger)"><span style="color:var(--muted)">' + (b.blocked_at || '') + '</span> BLOCK ' + (b.ip || '') + ' ' + (b.reason || '') + '</div>';
 }).join('');
 }
 } catch(e){}
 }

 // Compliance & Audit status
 async function loadCompliance() {
 try {
 const [statsResp, chainResp] = await Promise.all([
 fetch('/api/compliance/stats').then(function(r){return r.json();}).catch(function(){return {};}),
 fetch('/api/compliance/verify').then(function(r){return r.json();}).catch(function(){return {};})
]);
 // Audit entries
 var el1 = document.getElementById('comp-entries');
 if (el1) el1.textContent = statsResp.total_entries || statsResp.total || 0;
 // Chain integrity
 var el2 = document.getElementById('comp-chain');
 if (el2) {
 var intact = chainResp.intact !== false;
 el2.textContent = intact ? 'OK' : 'BROKEN';
 el2.style.color = intact ? 'var(--success)' : 'var(--danger)';
 }
 // Frameworks
 var el3 = document.getElementById('comp-frameworks');
 if (el3) {
 var fw = statsResp.frameworks || statsResp.framework_status || {};
 var names = Object.keys(fw).filter(function(k){return fw[k];});
 el3.textContent = names.length ? names.join(', ') : 'SOC2, GDPR';
 }
 // Reports count
 var el4 = document.getElementById('comp-reports');
 if (el4) el4.textContent = statsResp.reports_generated || 0;
 // Recent audit entries
 var logEl = document.getElementById('comp-log');
 if (logEl) {
 fetch('/api/audit?limit=5').then(function(r){return r.json();}).then(function(data) {
 var entries = data.entries || data || [];
 if (Array.isArray(entries) && entries.length) {
 logEl.innerHTML = entries.slice(-5).map(function(e) {
 return '<div style="padding:2px 4px;border-bottom:1px solid var(--border);font-size:0.65rem"><span style="color:var(--muted)">' + (e.timestamp ? new Date(e.timestamp).toLocaleTimeString() : '') + '</span> ' + (e.action || e.event || '?') + ' by ' + (e.username || e.user || '?') + '</div>';
 }).join('');
 }
 }).catch(function(){});
 }
 } catch(e){}
 }

 // Expose for polling IIFE
 window.loadAutomatedResponse = loadAutomatedResponse;
 window.loadCompliance = loadCompliance;

 async function loadScorerStats() {
 try {
 const resp = await fetch('/api/scorer');
 const s = await resp.json();
 const ad = s.anomaly_detector || {};
 const ae = s.autoencoder || {};
 const bp = s.behavior_profiler || {};
 const ip = s.ip_reputation || {};
 const hd = s.historical_db || {};
 const sh = s.shap_explainer || {};
 document.getElementById('sc-trained').textContent = ad.trained ? 'Yes' : 'No';
 document.getElementById('sc-trained').className = 'metric-value ' + (ad.trained ? 'good' : 'warn');
 document.getElementById('sc-ae-trained').textContent = ae.trained ? 'Yes' : 'No';
 document.getElementById('sc-ae-trained').className = 'metric-value ' + (ae.trained ? 'good' : 'warn');
 document.getElementById('sc-samples').textContent = ad.training_samples || ae.buffer_size || 0;
 document.getElementById('sc-users').textContent = bp.tracked_users || 0;
 document.getElementById('sc-ips').textContent = ip.known_malicious || 0;
 document.getElementById('sc-incidents').textContent = hd.total_incidents || 0;
 document.getElementById('sc-shap').textContent = sh.shap_installed ? 'Yes' : 'No (built-in)';
 document.getElementById('sc-shap').className = 'metric-value ' + (sh.shap_installed ? 'good' : '');

 // Render weights
 const w = s.weights || {};
 const wDisplay = document.getElementById('weights-display');
 wDisplay.innerHTML = Object.entries(w).map(([k,v]) => `
 <div class="metric-row">
 <span class="metric-label">${k.replace(/_/g,' ')}</span>
 <span class="metric-value">${(v*100).toFixed(0)}%</span>
 </div>
 `).join('');

 // Update model performance bars
 document.getElementById('mp-if-status').textContent = ad.trained ? `Trained (${ad.training_samples} samples)` : 'Not trained';
 document.getElementById('mp-if-status').className = 'metric-value ' + (ad.trained ? 'good' : 'warn');
 document.getElementById('mp-if-bar').style.width = ad.trained ? '100%' : `${Math.min((ad.training_samples||0)/50*100, 99)}%`;
 
 document.getElementById('mp-ae-status').textContent = ae.trained ? `Trained (threshold: ${ae.threshold || '--'})` : 'Not trained';
 document.getElementById('mp-ae-status').className = 'metric-value ' + (ae.trained ? 'good' : 'warn');
 document.getElementById('mp-ae-bar').style.width = ae.trained ? '100%' : `${Math.min((ae.buffer_size||0)/50*100, 99)}%`;
 
 document.getElementById('mp-bp-status').textContent = `${bp.tracked_users || 0} users tracked`;
 document.getElementById('mp-bp-status').className = 'metric-value ' + ((bp.tracked_users||0) > 0 ? 'good' : '');
 document.getElementById('mp-bp-bar').style.width = `${Math.min((bp.tracked_users||0)/12*100, 100)}%`;
 
 const ensScore = ad.trained && ae.trained ? 'Ensemble active' : (ad.trained ? 'IF only' : (ae.trained ? 'AE only' : 'Warming up'));
 document.getElementById('mp-ens-status').textContent = ensScore;
 document.getElementById('mp-ens-status').className = 'metric-value ' + (ad.trained && ae.trained ? 'good' : 'warn');

 // Update Trust Score panel
 const trust = s.trust || {};
 const tsVal = document.getElementById('trust-score-value');
 const tsLabel = document.getElementById('trust-score-label');
 const tsBar = document.getElementById('trust-score-bar');
 if (trust.trust_score != null) {
 tsVal.textContent = trust.trust_score.toFixed(0);
 tsLabel.textContent = trust.trust_label || trust.trust_level || '';
 tsBar.style.width = trust.trust_score + '%';
 if (trust.trust_level === 'high') tsVal.style.color = 'var(--success)';
 else if (trust.trust_level === 'moderate') tsVal.style.color = 'var(--accent-light)';
 else if (trust.trust_level === 'developing') tsVal.style.color = 'var(--high)';
 else tsVal.style.color = 'var(--critical)';
 }
 const eq = trust.explanation_quality || {};
 document.getElementById('trust-agreement').textContent = eq.agreement_rate != null ? (eq.agreement_rate*100).toFixed(0)+'%' : '--';
 document.getElementById('trust-quality').textContent = eq.quality_score != null ? (eq.quality_score*100).toFixed(0)+'%' : '--';
 document.getElementById('trust-calibration').textContent = eq.calibration_error != null ? (eq.calibration_error*100).toFixed(1)+'%' : '--';
 document.getElementById('trust-feedback-count').textContent = trust.total_feedback || 0;
 document.getElementById('trust-streak').textContent = trust.consecutive_agreements || 0;

 // Render model performance with ensemble stats
 const ens = s.ensemble || {};
 const ensMP = ens.model_performance || {};

 // Update executive summary
 loadExecutiveSummary();
 loadSOARStatus();
 loadIncidents(); loadTimeline(); loadWebhooks();
 } catch(e){}
 }

 async function loadExecutiveSummary() {
 try {
 const resp = await fetch('/api/report/ai');
 const report = await resp.json();
 const metrics = report.metrics_snapshot || {};
 const roi = report.roi_summary || {};

 // Show executive summary panel
 const summaryEl = document.getElementById('exec-summary');
 if (summaryEl && metrics.alerts_received > 0) {
 summaryEl.style.display = 'block';
 document.getElementById('kpi-suppress').textContent = (metrics.noise_suppressed_pct || 0).toFixed(0) + '%';
 document.getElementById('kpi-time').textContent = (roi.batch_time_saved_hours || 0).toFixed(1) + 'h';
 document.getElementById('kpi-cost').textContent = '$' + (roi.batch_cost_saved_usd || 0).toFixed(0);
 document.getElementById('kpi-trust').textContent = (metrics.trust_score || 0).toFixed(0) + '/100';
 document.getElementById('exec-narrative').textContent = report.narrative || '';
 }

 // Update ROI bar
 const roiBar = document.getElementById('roi-bar');
 if (roiBar && metrics.alerts_received > 0) {
 roiBar.style.display = 'flex';
 document.getElementById('roi-time').textContent = (roi.batch_time_saved_hours || 0).toFixed(1) + 'h';
 document.getElementById('roi-cost').textContent = '$' + (roi.batch_cost_saved_usd || 0).toFixed(0);
 document.getElementById('roi-auto').textContent = roi.alerts_automated_per_batch || 0;
 document.getElementById('roi-trust').textContent = (metrics.trust_score || 0).toFixed(0);
 }
 } catch(e){}
 }

 async function loadSOARStatus() {
 try {
 const resp = await fetch('/api/automation');
 const data = await resp.json();
 const m = data.metrics || {};
 document.getElementById('soar-rules').textContent = m.active_rules || 0;
 document.getElementById('soar-actions').textContent = m.total_events || 0;
 document.getElementById('soar-time').textContent = (m.total_time_saved_hours || 0).toFixed(1) + 'h';
 document.getElementById('soar-cost').textContent = '$' + (m.estimated_cost_saved || 0).toFixed(0);

 // Render recent action log
 const events = data.recent_events || [];
 const logEl = document.getElementById('soar-log');
 if (logEl && events.length > 0) {
 logEl.innerHTML = events.slice(0, 5).map(e => {
 const time = e.timestamp ? new Date(e.timestamp).toLocaleTimeString() : '';
 return `<div class="log-entry"><span class="log-time">${time}</span><span class="log-action">${e.action}</span><span>${e.target || ''}</span></div>`;
 }).join('');
 }
 } catch(e){}
 }

 async function loadIncidents() {
 try {
 const resp = await fetch('/api/incidents/metrics');
 const m = await resp.json();
 document.getElementById('inc-active').textContent = m.active_incidents || 0;
 document.getElementById('inc-contained').textContent = m.auto_contained || 0;
 document.getElementById('inc-escalated').textContent = m.escalated || 0;
 document.getElementById('inc-sla').textContent = m.currently_sla_breached || 0;
 document.getElementById('inc-mttr').textContent = m.mttr_minutes > 0 ? m.mttr_minutes.toFixed(0) + 'm' : '--';
 const sev = m.severity_distribution || {};
 document.getElementById('inc-p1').textContent = sev.P1 || 0;
 document.getElementById('inc-p2').textContent = sev.P2 || 0;
 document.getElementById('inc-p3').textContent = sev.P3 || 0;

 // Load active incidents list
 const incResp = await fetch('/api/incidents/active');
 const incidents = await incResp.json();
 const listEl = document.getElementById('inc-list');
 if (listEl && incidents.length > 0) {
 const sevColors = {P1: 'var(--critical)', P2: 'var(--high)', P3: 'var(--medium)', P4: 'var(--info)'};
 listEl.innerHTML = incidents.slice(0, 5).map(inc => {
 const timeLeft = inc.time_remaining_minutes != null ? inc.time_remaining_minutes.toFixed(0) + 'm left' : '';
 const slaStyle = inc.sla_breached ? 'color:var(--critical)' : '';
 return `<div style="padding:3px 0;border-bottom:1px solid rgba(255,255,255,0.05);font-size:0.65rem">
 <span style="color:${sevColors[inc.severity] || 'inherit'};font-weight:600">${inc.severity}</span>
 <span style="color:var(--text-dim);margin-left:4px">${inc.playbook_name || 'Generic'}</span>
 <span style="float:right" ${slaStyle}>${inc.status} ${timeLeft}</span>
 </div>`;
 }).join('');
 } else if (listEl) {
 listEl.innerHTML = '<div style="color:var(--text-dim);font-size:0.65rem;padding:4px 0">No active incidents</div>';
 }
 } catch(e){}
 }

 async function loadTimeline() {
 try {
 const resp = await fetch('/api/incidents/timeline?limit=10');
 const data = await resp.json();
 const container = document.getElementById('incident-timeline');
 if (!container) return;
 const tl = data.timeline || [];
 const liveBadge = document.getElementById('tl-live');
 if (liveBadge) liveBadge.style.display = tl.length > 0 ? 'inline' : 'none';

 // Update summary counts
 let activeCount = 0, completedCount = 0, slaOk = 0, slaBreach = 0;
 tl.forEach(item => {
 const st = (item.incident && item.incident.status) || '';
 if (['open','investigating','containing'].includes(st)) activeCount++;
 else completedCount++;
 if (item.incident && item.incident.sla_breached) slaBreach++;
 else slaOk++;
 });
 const setTxt = (id, txt) => { const el = document.getElementById(id); if (el) el.textContent = txt; };
 setTxt('tl-active-count', activeCount + ' Active');
 setTxt('tl-completed-count', completedCount + ' Contained');
 setTxt('tl-sla-ok', slaOk + ' SLA OK');
 setTxt('tl-sla-breached', slaBreach + ' Breached');
 const slaBreachEl = document.getElementById('tl-sla-breached');
 if (slaBreachEl) slaBreachEl.style.display = slaBreach > 0 ? 'inline' : 'none';

 if (tl.length === 0) {
 container.innerHTML = '<div class="tl-empty"><div class="icon">&#128737;</div>No active incidents alerts above threshold auto-create containment playbooks</div>';
 return;
 }

 container.innerHTML = tl.map(item => {
 const inc = item.incident || {};
 const sev = (inc.severity || 'P4_low').replace(/_/g, ' ');
 const sevClass = (inc.severity || 'P4').split('_')[0];
 const borderClass = sevClass.toLowerCase() + '-border';
 const statusClass = inc.status || 'open';
 const pct = item.progress_pct || 0;
 const pClass = item.failed_steps > 0 ? 'partial' : pct >= 100 ? 'success' : 'active';
 const hasRunning = (item.events || []).some(e => e.step_status === 'running');

 // SLA display
 const slaRemaining = inc.time_remaining_minutes;
 let slaHtml = '';
 if (slaRemaining != null) {
 const mins = Math.floor(slaRemaining);
 const secs = Math.round((slaRemaining - mins) * 60);
 if (inc.sla_breached) {
 slaHtml = `<span class="tl-sla breached">SLA BREACHED</span>`;
 } else if (slaRemaining < 5) {
 slaHtml = `<span class="tl-sla warning">${mins}m ${secs}s left</span>`;
 } else {
 slaHtml = `<span class="tl-sla ok">${mins}m SLA</span>`;
 }
 }

 // Step details with animated rendering
 const stepsHtml = (item.events || []).map((ev, idx) => {
 const dotClass = ev.step_status || 'pending';
 const isActive = ev.step_status === 'running';
 const timeStr = ev.completed_at
 ? new Date(ev.completed_at).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'})
 : ev.started_at && isActive
 ? 'RUNNING'
 : ev.started_at
 ? new Date(ev.started_at).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'})
 : '';

 // Result badge
 let resultHtml = '';
 if (ev.result) {
 if (ev.result.error) {
 resultHtml = `<div class="tl-step-result failed">&#10007; ${esc(String(ev.result.error))}</div>`;
 } else if (ev.result.time_saved) {
 resultHtml = `<div class="tl-step-result success">&#10003; +${ev.result.time_saved.toFixed(0)}s saved</div>`;
 } else if (ev.result.automated) {
 resultHtml = `<div class="tl-step-result info">&#10003; Automated</div>`;
 } else if (ev.result.action) {
 resultHtml = `<div class="tl-step-result success">&#10003; ${esc(ev.result.action)}</div>`;
 }
 }

 return `<div class="tl-step" style="${isActive ? 'color:var(--text)' : ''}">
 <div class="tl-step-dot ${dotClass}"></div>
 <div class="tl-step-label"><strong>${esc(ev.step_label || ev.step_action || 'Step ' + (idx+1))}</strong></div>
 <div class="tl-step-time ${isActive ? 'active' : ''}">${timeStr}</div>
 </div>
 ${resultHtml}`;
 }).join('');

 // Created time
 const createdAt = inc.created_at ? new Date(inc.created_at * 1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'}) : '';

 return `<div class="tl-incident ${borderClass}">
 <div class="tl-header">
 <span class="tl-severity ${inc.severity || ''}">${sev}</span>
 <span class="tl-title" title="${esc(inc.title || '')}">${esc(inc.title || 'Unknown')}</span>
 ${slaHtml}
 <span class="tl-status ${statusClass}">${(inc.status || 'open').toUpperCase()}</span>
 </div>
 <div class="tl-meta">
 <span>${inc.playbook_name || 'Generic'}</span>
 <span class="tl-meta-sep"></span>
 <span>${item.completed_steps}/${item.total_steps} steps</span>
 <span class="tl-meta-sep"></span>
 <span>${inc.assigned_to || 'Unassigned'}</span>
 ${createdAt ? `<span class="tl-meta-sep"></span><span>Created ${createdAt}</span>` : ''}
 ${hasRunning ? `<span class="tl-meta-sep"></span><span style="color:var(--high);animation:tl-sla-warning 1s infinite">EXECUTING</span>` : ''}
 </div>
 <div class="tl-progress"><div class="tl-progress-fill ${pClass}" style="width:${pct}%"></div></div>
 <div class="tl-steps">${stepsHtml}</div>
 </div>`;
 }).join('');
 } catch(e) {}
 }

 async function loadWebhooks() {
 try {
 const resp = await fetch('/api/webhooks');
 const data = await resp.json();
 document.getElementById('wh-active').textContent = data.stats?.active_webhooks || 0;
 document.getElementById('wh-delivered').textContent = data.stats?.successful || 0;
 document.getElementById('wh-failed').textContent = data.stats?.failed || 0;

 const list = document.getElementById('wh-list');
 if (data.webhooks?.length) {
 list.innerHTML = data.webhooks.map(w => {
 const provColors = { slack: '#4a154b', teams: '#6264a7', pagerduty: '#06ac38' };
 const color = provColors[w.provider] || '#666';
 return `<div style="display:flex;align-items:center;gap:0.4rem;padding:0.2rem 0;border-bottom:1px solid var(--border)">
 <span style="width:8px;height:8px;border-radius:50%;background:${w.enabled ? color : '#666'};flex-shrink:0"></span>
 <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${w.name}</span>
 <span style="color:var(--text-muted);font-size:0.65rem">${w.provider}</span>
 <span style="color:${w.enabled ? 'var(--success)' : 'var(--text-muted)'};font-size:0.65rem">${w.enabled ? 'ON' : 'OFF'}</span>
 </div>`;
 }).join('');
 } else {
 list.innerHTML = '<div style="color:var(--text-muted);font-size:0.7rem;padding:0.3rem 0">No webhooks configured</div>';
 }
 } catch(e) {}
 }

 function updateSeverityChart() {
 // Build severity distribution from allResults
 const dist = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
 allResults.forEach(r => {
 const s = r.priority?.composite || 0;
 if (s >= 7) dist.critical++;
 else if (s >= 5) dist.high++;
 else if (s >= 3) dist.medium++;
 else if (s >= 1) dist.low++;
 else dist.info++;
 });
 const total = Object.values(dist).reduce((a,b)=>a+b,0) || 1;
 const colors = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', info: 'var(--info)' };
 
 const chart = document.getElementById('sev-chart');
 if (chart) {
 chart.innerHTML = Object.entries(dist).map(([k,v]) => {
 const pct = (v/total*100).toFixed(1);
 return v > 0 ? `<div style="width:${pct}%;background:${colors[k]};border-radius:2px" title="${k}: ${v}"></div>` : '';
 }).join('');
 
 const legend = document.getElementById('sev-legend');
 if (legend) {
 legend.innerHTML = Object.entries(dist).map(([k,v]) => 
 `<span style="font-size:0.6rem;color:${colors[k]}"> ${k}: ${v}</span>`
).join('');
 }
 }
 }

 async function loadIntegrationHealth() {
 try {
 const resp = await fetch('/api/integrations');
 const data = await resp.json();
 const chips = [];
 for (const [name, info] of Object.entries(data)) {
 const cls = info.connected ? 'connected' : 'offline';
 const label = name.charAt(0).toUpperCase() + name.slice(1);
 chips.push(`<div class="int-chip ${cls}">${label}: ${info.connected ? 'connected' : 'offline'}</div>`);
 }
 document.getElementById('int-status').innerHTML = chips.join('');
 } catch(e){}
 }

 function filterBy(btn, action) {
 document.querySelectorAll('.filter-btn').forEach(b=>b.classList.remove('active'));
 btn.classList.add('active');
 renderResults(action === 'all' ? allResults : allResults.filter(r=>r.action===action));
 }

 let currentSort = 'score';
 function sortBy(btn, field) {
 currentSort = field;
 // Update sort button active state
 document.querySelectorAll('.filter-bar div:last-child.filter-btn').forEach(b=>b.classList.remove('active'));
 btn.classList.add('active');
 // Re-sort allResults and re-render
 allResults.sort((a,b) => {
 if (field === 'score') return (b.priority?.composite||0) - (a.priority?.composite||0);
 if (field === 'severity') {
 const sevOrder = {critical:4,high:3,medium:2,low:1,info:0};
 const sa = (a.priority?.composite||0) >= 7 ? 4 : (a.priority?.composite||0) >= 5 ? 3 : (a.priority?.composite||0) >= 3 ? 2 : (a.priority?.composite||0) >= 1 ? 1 : 0;
 const sb = (b.priority?.composite||0) >= 7 ? 4 : (b.priority?.composite||0) >= 5 ? 3 : (b.priority?.composite||0) >= 3 ? 2 : (b.priority?.composite||0) >= 1 ? 1 : 0;
 return sb - sa;
 }
 if (field === 'time') return 0; // demo data has no timestamps, keep current order
 return 0;
 });
 renderResults(allResults);
 }

 function clearAll() {
 allResults = [];
 document.getElementById('alert-list').innerHTML = '<div class="empty-state"><div class="icon">Cleared</div><p>Click Load Demo Alerts to start.</p></div>';
 ['s-total','s-kept','s-suppressed','s-groups','s-escalate','s-investigate','s-monitor','s-feedback']
.forEach(id => document.getElementById(id).textContent = '0');
 const tl = document.getElementById('incident-timeline');
 if (tl) tl.innerHTML = '<div style="color:var(--text-muted);font-size:0.75rem;padding:0.5rem 0">Load alerts to see the containment timeline</div>';
 const tlLive = document.getElementById('tl-live');
 if (tlLive) tlLive.style.display = 'none';
 }

 function renderSHAPWaterfall(r) {
 // SHAP-style waterfall: shows how each feature pushes the score up or down
 const s = r.priority;
 const factors = [
 { name: 'Base Severity', val: s.threat_score, color: '#ff4757' },
 { name: 'Asset Criticality', val: s.asset_score, color: '#ff7f50' },
 { name: 'Confidence', val: s.confidence_score, color: '#5f5fc4' },
 { name: 'Correlation', val: s.correlation_score, color: '#70a1ff' },
 { name: 'Temporal', val: s.temporal_score, color: '#ffa502' },
];
 // Normalize: each factor's contribution to the final score
 const total = factors.reduce((a,f) => a + f.val, 0) || 1;
 const maxVal = Math.max(...factors.map(f => f.val));
 
 const rows = factors.sort((a,b) => b.val - a.val).map(f => {
 const pct = (f.val / maxVal * 100).toFixed(0);
 const contrib = (f.val / total * 100).toFixed(1);
 return `<div class="shap-row">
 <span class="shap-label">${f.name}</span>
 <div class="shap-bar-container">
 <div class="shap-bar positive" style="width:${pct}%;background:${f.color}"></div>
 </div>
 <span class="shap-value pos">${contrib}%</span>
 </div>`;
 }).join('');

 // SHAP narrative
 const narrative = (r.explanation && r.explanation.shap_attributions && r.explanation.shap_attributions.narrative) || '';
 
 return `<div class="shap-waterfall">
 <h4>SHAP Feature Attribution</h4>
 ${rows}
 ${narrative ? `<div class="shap-narrative"><strong>AI Explanation:</strong> ${esc(narrative)}</div>` : ''}
 </div>`;
 }

 function renderLIME(r) {
 // LIME-style local explanation: highlights the TOP 3 features
 // that most influenced THIS specific alert's score
 const s = r.priority;
 const features = [
 { name: 'Threat Severity', value: s.threat_score, weight: 0.20 },
 { name: 'IP Reputation', value: 1.0 - (r.explanation?.shap_attributions?.attributions?.ip_reputation || 0.5), weight: 0.15 },
 { name: 'User Behavior', value: r.explanation?.shap_attributions?.attributions?.behavior_deviation || 0.3, weight: 0.15 },
 { name: 'Anomaly Score', value: r.explanation?.shap_attributions?.attributions?.anomaly_score || 0.3, weight: 0.15 },
 { name: 'Historical Risk', value: r.explanation?.shap_attributions?.attributions?.historical_risk || 0.5, weight: 0.15 },
 { name: 'Confidence', value: s.confidence_score, weight: 0.10 },
 { name: 'Asset Value', value: s.asset_score, weight: 0.10 },
];
 
 // Compute local importance = weight * value
 const local = features.map(f => ({
...f,
 importance: f.weight * f.value,
 })).sort((a,b) => b.importance - a.importance);

 const top3 = local.slice(0, 3);
 const maxImp = Math.max(...top3.map(f => f.importance), 0.01);
 
 const rows = top3.map(f => {
 const pct = (f.importance / maxImp * 100).toFixed(0);
 const level = f.importance > 0.12 ? 'high' : (f.importance > 0.06 ? 'medium' : 'low');
 return `<div class="lime-feature">
 <span class="name">${f.name}</span>
 <span class="impact ${level}">${(f.importance * 100).toFixed(1)}% influence</span>
 </div>`;
 }).join('');

 return `<div class="lime-panel">
 <h4>LIME Local Explanation — Top Influencing Factors</h4>
 ${rows}
 <div style="font-size:0.6rem;color:var(--text-muted);margin-top:0.3rem">
 These 3 factors account for ${((top3.reduce((a,f)=>a+f.importance,0) / local.reduce((a,f)=>a+f.importance,0)) * 100).toFixed(0)}% of this alert's score.
 </div>
 </div>`;
 }

 function renderConfidenceBreakdown(r) {
 // Confidence Breakdown: shows per-model confidence and trust indicators
 const ctx = r.explanation?.shap_attributions || {};
 const ensemble = ctx.ensemble || {};
 const modelScores = ensemble.model_scores || {};
 const agreement = ensemble.agreement || 0;
 const confidence = ensemble.confidence || 0;
 const indicators = ctx.trust_indicators || [];
 const breakdown = ctx.confidence_breakdown || {};
 const summary = breakdown.summary || {};

 if (Object.keys(modelScores).length === 0) return '';

 const modelNames = {
 isolation_forest: 'Isolation Forest',
 autoencoder: 'Autoencoder',
 behavior_profiler: 'Behavior',
 ip_reputation: 'IP Rep',
 historical_risk: 'Historical',
 confidence_score: 'Source Conf',
 };

 const maxBar = 100;
 const modelRows = Object.entries(modelScores).map(([name, data]) => {
 const display = modelNames[name] || name;
 const score = (data.score * 100).toFixed(0);
 const color = data.score > 0.6 ? 'var(--critical)' : (data.score > 0.3 ? 'var(--high)' : 'var(--success)');
 return `<div class="confidence-model">
 <span class="model-name">${display}</span>
 <div class="model-score-bar"><div class="model-score-fill" style="width:${score}%;background:${color}"></div></div>
 <span class="model-score-val" style="color:${color}">${score}%</span>
 </div>`;
 }).join('');

 const indicatorRows = indicators.map(ind => {
 return `<div class="trust-indicator"><span class="icon">${ind.icon}</span> <span class="trust-badge ${ind.type}">${ind.label}</span> <span style="font-size:0.6rem;color:var(--text-muted)">${ind.detail}</span></div>`;
 }).join('');

 return `<div class="confidence-breakdown" style="margin-top:0.5rem;padding:0.5rem 0.65rem;background:var(--surface2);border-radius:6px">
 <h4 style="font-size:0.65rem;text-transform:uppercase;color:var(--accent-light);margin-bottom:0.3rem;letter-spacing:0.05em">Confidence Breakdown</h4>
 ${modelRows}
 <div style="margin-top:0.4rem;padding-top:0.3rem;border-top:1px solid var(--border);font-size:0.6rem;display:flex;gap:0.8rem">
 <span>Agreement: <strong style="color:${agreement > 0.7 ? 'var(--success)' : 'var(--high)'}">${(agreement*100).toFixed(0)}%</strong></span>
 <span>Confidence: <strong>${(confidence*100).toFixed(0)}%</strong></span>
 ${summary.score_spread != null ? `<span>Spread: <strong>${(summary.score_spread*100).toFixed(0)}%</strong></span>` : ''}
 </div>
 ${indicatorRows ? `<div style="margin-top:0.4rem;border-top:1px solid var(--border);padding-top:0.3rem">${indicatorRows}</div>` : ''}
 </div>`;
 }

 function esc(s) { return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

 // WebSocket Real-Time Streaming 
 let ws = null;
 let isLive = true;
 let wsReconnectTimer = null;
 let wsEventCount = 0;

 function connectWebSocket() {
 const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
 const wsUrl = `${protocol}//${location.host}/ws`;
 ws = new WebSocket(wsUrl);

 ws.onopen = () => {
 updateLiveIndicator('connected');
 if (wsReconnectTimer) { clearTimeout(wsReconnectTimer); wsReconnectTimer = null; }
 };

 ws.onclose = () => {
 updateLiveIndicator('disconnected');
 // Auto-reconnect after 3 seconds
 if (isLive) wsReconnectTimer = setTimeout(connectWebSocket, 3000);
 };

 ws.onerror = () => { ws.close(); };

 ws.onmessage = (event) => {
 if (!isLive) return;
 try {
 const msg = JSON.parse(event.data);
 wsEventCount++;
 handleWSEvent(msg);
 } catch(e) {}
 };
 }

 function handleWSEvent(msg) {
 const type = msg.event;
 const data = msg.data || {};

 if (type === 'connected') {
 // Server confirmed connection — refresh all panels
 loadFeedbackMetrics();
 loadScorerStats();
 loadIncidents(); loadTimeline(); loadWebhooks();
 return;
 }

 if (type === 'triage_complete') {
 // Update stats bar
 const s = data.summary || {};
 document.getElementById('s-total').textContent = s.total_received || 0;
 document.getElementById('s-kept').textContent = s.after_filtering || 0;
 document.getElementById('s-suppressed').textContent = s.suppressed || 0;
 document.getElementById('s-groups').textContent = s.correlated_groups || 0;
 const acts = s.action_distribution || {};
 document.getElementById('s-escalate').textContent = acts.escalate || 0;
 document.getElementById('s-investigate').textContent = acts.investigate || 0;
 document.getElementById('s-monitor').textContent = acts.monitor || 0;
 // Refresh panels
 loadFeedbackMetrics();
 loadScorerStats();
 loadIncidents(); loadTimeline(); loadWebhooks();
 // Flash the LIVE indicator
 flashLive();
 }

 if (type === 'feedback_recorded') {
 loadFeedbackMetrics();
 loadScorerStats();
 flashLive();
 }

 if (type.startsWith('incident_')) {
 loadIncidents(); loadTimeline(); loadWebhooks();
 flashLive();
 }

 if (type === 'metrics_update') {
 loadFeedbackMetrics();
 loadScorerStats();
 loadIncidents(); loadTimeline(); loadWebhooks();
 }

 if (type === 'pong') {
 // Connection health confirmed
 }
 }

 function updateLiveIndicator(state) {
 const el = document.getElementById('live-indicator');
 if (!el) return;
 if (state === 'connected') {
 el.classList.remove('paused');
 el.innerHTML = '<div class="live-dot"></div> LIVE';
 } else {
 el.classList.add('paused');
 el.innerHTML = '<div class="live-dot"></div> RECONNECTING';
 }
 }

 function flashLive() {
 const el = document.getElementById('live-indicator');
 if (!el) return;
 el.style.textShadow = '0 0 8px #00ff88';
 setTimeout(() => { el.style.textShadow = ''; }, 400);
 }

 function toggleLive() {
 isLive = !isLive;
 if (isLive) {
 connectWebSocket();
 } else {
 if (ws) ws.close();
 updateLiveIndicator('disconnected');
 const el = document.getElementById('live-indicator');
 if (el) {
 el.classList.add('paused');
 el.innerHTML = '<div class="live-dot"></div> PAUSED';
 }
 }
 }

 // Connect on load
 connectWebSocket();
 // Make live indicator clickable
 document.getElementById('live-indicator').onclick = toggleLive;
 document.getElementById('live-indicator').style.cursor = 'pointer';

 function getDemoAlerts() {
 const now = new Date();
 const h = n => new Date(now - n*3600000).toISOString();
 return [
 { title:"Ransomware encryption on WS-PROD-03", description:"Rapid file encryption across shares. mimikatz.exe spawned cmd.exe then vssadmin to delete shadows.", source:"edr", severity:"critical", category:"malware", timestamp:h(0.1), metadata:{source_ip:"10.0.5.32",destination_ip:"10.0.1.50",hostname:"WS-PROD-03",user:"svc-backup",process_name:"mimikatz.exe",mitre_technique:"T1486"}, confidence:0.97, asset_criticality:0.95, threat_intel_match:true, tags:["ransomware"] },
 { title:"Credential dump on DC-01", description:"Mimikatz on domain controller. LSASS accessed by unauthorized binary.", source:"edr", severity:"critical", category:"credential_access", timestamp:h(0.2), metadata:{source_ip:"10.0.1.10",hostname:"DC-01",user:"SYSTEM",process_name:"mimikatz.exe",mitre_technique:"T1003"}, confidence:0.95, asset_criticality:1.0, threat_intel_match:true },
 { title:"Data exfiltration to external IP", description:"2GB encrypted transfer to 198.51.100.23:443.", source:"firewall", severity:"high", category:"data_exfiltration", timestamp:h(0.5), metadata:{source_ip:"10.0.5.32",destination_ip:"198.51.100.23",destination_port:443,hostname:"WS-PROD-03",user:"svc-backup"}, confidence:0.85, asset_criticality:0.9 },
 { title:"Lateral movement via PsExec", description:"PsExec on DB-PROD by svc-backup from WS-PROD-03.", source:"siem", severity:"high", category:"lateral_movement", timestamp:h(1.5), metadata:{source_ip:"10.0.5.32",destination_ip:"10.0.2.20",hostname:"DB-PROD",user:"svc-backup",mitre_technique:"T1021"}, confidence:0.88, asset_criticality:0.85 },
 { title:"C2 DNS query detected", description:"Emotet C2 domain dz4k7q9.example.com resolved.", source:"ndr", severity:"high", category:"command_and_control", timestamp:h(0.3), metadata:{source_ip:"10.0.4.18",hostname:"WORKSTATION-18",domain:"dz4k7q9.example.com",mitre_technique:"T1071"}, confidence:0.88, asset_criticality:0.5, threat_intel_match:true },
 { title:"Brute force on VPN", description:"847 failed logins from 203.0.113.45.", source:"ids", severity:"medium", category:"initial_access", timestamp:h(2), metadata:{source_ip:"203.0.113.45",destination_port:4433,hostname:"VPN-GW-01",user:"multiple",mitre_technique:"T1110"}, confidence:0.75, asset_criticality:0.6 },
 { title:"Suspicious PowerShell", description:"Base64-encoded command decoded, external download.", source:"edr", severity:"medium", category:"execution", timestamp:h(3), metadata:{source_ip:"10.0.3.47",hostname:"WORKSTATION-47",user:"jdoe",process_name:"powershell.exe",mitre_technique:"T1059"}, confidence:0.7, asset_criticality:0.4 },
 { title:"Scheduled task persistence", description:"Task SystemUpdate points to PowerShell in TEMP.", source:"siem", severity:"medium", category:"persistence", timestamp:h(4), metadata:{source_ip:"10.0.2.15",hostname:"SRV-WEB-02",user:"Administrator",mitre_technique:"T1053"}, confidence:0.65, asset_criticality:0.55 },
 { title:"Phishing email to finance", description:"Invoice phishing with credential harvesting link.", source:"email", severity:"medium", category:"phishing", timestamp:h(8), metadata:{email_subject:"Urgent: Invoice",url:"https://pay.example.com/login",user:"finance@corp.com"}, confidence:0.5, asset_criticality:0.5 },
 { title:"SSH brute force from Tor", description:"200+ SSH failures from 185.220.101.1.", source:"firewall", severity:"medium", category:"initial_access", timestamp:h(12), metadata:{source_ip:"185.220.101.1",destination_port:22,hostname:"jump-server-01"}, confidence:0.72, asset_criticality:0.6 },
 { title:"Port scan from internal", description:"SYN scan across 10.0.1.0/24.", source:"ndr", severity:"low", category:"discovery", timestamp:h(6), metadata:{source_ip:"10.0.3.22",hostname:"WORKSTATION-22",mitre_technique:"T1046"}, confidence:0.6, asset_criticality:0.3 },
 { title:"Anomalous admin login", description:"03:47 UTC login for admin_jsmith.", source:"siem", severity:"low", category:"initial_access", timestamp:h(10), metadata:{hostname:"PROD-APP-01",user:"admin_jsmith"}, confidence:0.4, asset_criticality:0.5 },
 { title:"Routine AV scan", description:"Windows Defender scan completed. Clean.", source:"edr", severity:"info", category:"unknown", timestamp:h(5), metadata:{hostname:"WORKSTATION-47"}, confidence:0.1, asset_criticality:0.1 },
 { title:"Known FP: PsExec flagged", description:"Sysinternals PsExec confirmed FP.", source:"edr", severity:"low", category:"unknown", timestamp:h(3), metadata:{hostname:"WORKSTATION-12",rule_id:"EDR-999"}, confidence:0.2, asset_criticality:0.2, is_known_true_positive:false },
];
 }
function toggleChat() {
 const panel = document.getElementById('chat-panel');
 panel.classList.toggle('open');
 if (panel.classList.contains('open')) {
 loadChatSuggestions();
 document.getElementById('chat-input').focus();
 }
 }

 async function sendChat() {
 const input = document.getElementById('chat-input');
 const text = input.value.trim();
 if (!text) return;
 input.value = '';

 const msgs = document.getElementById('chat-messages');
 msgs.innerHTML += `<div class="chat-msg user">${esc(text)}</div>`;
 msgs.scrollTop = msgs.scrollHeight;

 // Show typing indicator
 const typing = document.createElement('div');
 typing.className = 'chat-msg ai';
 typing.textContent = 'Thinking...';
 typing.id = 'chat-typing';
 msgs.appendChild(typing);
 msgs.scrollTop = msgs.scrollHeight;

 try {
 const resp = await fetch('/api/chat', {
 method: 'POST',
 headers: {'Content-Type':'application/json'},
 body: JSON.stringify({ query: text }),
 });
 const data = await resp.json();
 typing.remove();

 // Format response with markdown-like formatting
 let html = (data.text || 'No response').replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
 html = html.replace(/`(.+?)`/g, '<code>$1</code>');
 html = html.replace(/\n/g, '<br>');

 // Add mini alert cards if we have data
 if (data.data && data.data.length > 0 && data.data.length <= 5) {
 html += '<div style="margin-top:0.5rem">';
 data.data.forEach(a => {
 const sc = a.score >= 7 ? 'var(--critical)' : a.score >= 5 ? 'var(--high)' : a.score >= 3 ? 'var(--medium)' : 'var(--success)';
 html += `<div class="alert-card-mini"><span class="score" style="color:${sc}">${a.score.toFixed(1)}/10</span> [${a.action}] ${a.summary || a.alert_id}</div>`;
 });
 html += '</div>';
 }

 msgs.innerHTML += `<div class="chat-msg ai">${html}</div>`;
 msgs.scrollTop = msgs.scrollHeight;

 // Update suggestions
 if (data.suggestions && data.suggestions.length) {
 const sugEl = document.getElementById('chat-suggestions');
 sugEl.innerHTML = data.suggestions.map(s => 
 `<button class="chat-sug-btn" onclick="document.getElementById('chat-input').value='${s.replace(/'/g, "\\'")}';sendChat()">${s}</button>`
).join('');
 }
 } catch(e) {
 typing.remove();
 msgs.innerHTML += `<div class="chat-msg ai">Sorry, I encountered an error. Please try again.</div>`;
 }
 }

 async function loadChatSuggestions() {
 try {
 const resp = await fetch('/api/chat/suggestions');
 const data = await resp.json();
 const sugEl = document.getElementById('chat-suggestions');
 if (data.suggestions && data.suggestions.length) {
 sugEl.innerHTML = data.suggestions.map(s => 
 `<button class="chat-sug-btn" onclick="document.getElementById('chat-input').value='${s.replace(/'/g, "\\'")}';sendChat()">${s}</button>`
).join('');
 }
 } catch(e) {}
 }

// Threat Map 
(function() {
 // Mercator projection: lat/lon -> SVG x/y
 function lonToX(lon) { return (lon + 180) * (1000 / 360); }
 function latToY(lat) {
 const latRad = lat * Math.PI / 180;
 const mercN = Math.log(Math.tan((Math.PI / 4) + (latRad / 2)));
 return 250 - (mercN * 250 / Math.PI);
 }

 // Country color map
 const COUNTRY_COLORS = {
 'US': '#3b82f6', 'CN': '#ef4444', 'RU': '#f97316', 'DE': '#a855f7',
 'UA': '#eab308', 'NL': '#06b6d4', 'CA': '#10b981', 'GB': '#6366f1',
 'FR': '#ec4899', 'BR': '#14b8a6', 'IN': '#f59e0b', 'JP': '#8b5cf6',
 'KR': '#0ea5e9', 'IL': '#f43f5e', 'IR': '#dc2626', 'KP': '#991b1b',
 };

 // Country code to IANA timezone mapping
 const COUNTRY_TZ = {
 'US': 'America/New_York', 'CA': 'America/Toronto', 'BR': 'America/Sao_Paulo',
 'MX': 'America/Mexico_City', 'AR': 'America/Argentina/Buenos_Aires',
 'CO': 'America/Bogota', 'CL': 'America/Santiago',
 'GB': 'Europe/London', 'DE': 'Europe/Berlin', 'FR': 'Europe/Paris',
 'NL': 'Europe/Amsterdam', 'IT': 'Europe/Rome', 'ES': 'Europe/Madrid',
 'PL': 'Europe/Warsaw', 'SE': 'Europe/Stockholm', 'NO': 'Europe/Oslo',
 'FI': 'Europe/Helsinki', 'UA': 'Europe/Kyiv', 'RO': 'Europe/Bucharest',
 'CZ': 'Europe/Prague', 'AT': 'Europe/Vienna', 'CH': 'Europe/Zurich',
 'RU': 'Europe/Moscow', 'TR': 'Europe/Istanbul',
 'CN': 'Asia/Shanghai', 'JP': 'Asia/Tokyo', 'KR': 'Asia/Seoul',
 'IN': 'Asia/Kolkata', 'SG': 'Asia/Singapore', 'HK': 'Asia/Hong_Kong',
 'TW': 'Asia/Taipei', 'TH': 'Asia/Bangkok', 'VN': 'Asia/Ho_Chi_Minh',
 'ID': 'Asia/Jakarta', 'MY': 'Asia/Kuala_Lumpur', 'PH': 'Asia/Manila',
 'PK': 'Asia/Karachi', 'BD': 'Asia/Dhaka',
 'AE': 'Asia/Dubai', 'SA': 'Asia/Riyadh', 'IL': 'Asia/Jerusalem',
 'IR': 'Asia/Tehran', 'IQ': 'Asia/Baghdad',
 'AU': 'Australia/Sydney', 'NZ': 'Pacific/Auckland',
 'NG': 'Africa/Lagos', 'ZA': 'Africa/Johannesburg', 'EG': 'Africa/Cairo',
 'KE': 'Africa/Nairobi', 'GH': 'Africa/Accra',
 'KP': 'Asia/Pyongyang', 'KZ': 'Asia/Almaty',
 };

 // Country code to flag emoji
 const CC_FLAGS = {
 'US':'🇺🇸','CN':'🇨🇳','RU':'🇷🇺','DE':'🇩🇪',
 'UA':'🇺🇦','NL':'🇳🇱','CA':'🇨🇦','GB':'🇬🇧',
 'FR':'🇫🇷','BR':'🇧🇷','IN':'🇮🇳','JP':'🇯🇵',
 'KR':'🇰🇷','IL':'🇮🇱','IR':'🇮🇷','KP':'🇰🇵',
 'AU':'🇦🇺','NG':'🇳🇬','ZA':'🇿🇦',
 'SG':'🇸🇬','HK':'🇭🇰','TW':'🇹🇼',
 'TH':'🇹🇭','VN':'🇻🇳','ID':'🇮🇩',
 'MX':'🇲🇽','AR':'🇦🇷','CO':'🇨🇴',
 'IT':'🇮🇹','ES':'🇪🇸','PL':'🇵🇱',
 'SE':'🇸🇪','NO':'🇳🇴','FI':'🇫🇮',
 'TR':'🇹🇷','AE':'🇦🇪','SA':'🇸🇦',
 'PK':'🇵🇰','EG':'🇪🇬','KE':'🇰🇪',
 };

 let lastMapUpdate = 0;
 const MAP_INTERVAL = 5000;
 let _clockInterval = null;

 async function updateThreatMap() {
 const svg = document.getElementById('threat-map');
 if (!svg) return;
 const now = Date.now();
 if (now - lastMapUpdate < MAP_INTERVAL) return;
 lastMapUpdate = now;

 try {
 const [linesResp, pointsResp, statsResp] = await Promise.all([
 fetch('/api/heatmap/attacks?limit=50'),
 fetch('/api/heatmap/points?limit=200&suspicious_only=true'),
 fetch('/api/heatmap/summary'),
]);
 const linesData = await linesResp.json();
 const pointsData = await pointsResp.json();
 const statsData = await statsResp.json();

 var attacks = linesData.attacks || [];
 renderAttackLines(svg, attacks);
 renderThreatDots(svg, pointsData.points || []);
 updateMapStats(statsData);
 recordAttackRates(pointsData.points || []);
 updateAttackRateReadout();
 updateMapLegend(attacks, pointsData.points || []);
 updateAttackerClocks(attacks);

 var liveEl = document.getElementById('map-live');
 if (liveEl && attacks.length > 0) {
 liveEl.style.display = 'inline';
 }

 // Auto-generate demo attacks if map is empty and watchdog is running
 if (attacks.length === 0 && watchdogRunning) {
 authFetch('/api/heatmap/generate-demo?count=30', {method: 'POST'})
.then(function(r) { return r.json(); })
.then(function(d) {
 if (d.generated > 0) {
 // Re-fetch on next cycle to render the new data
 lastMapUpdate = 0;
 }
 }).catch(function() {});
 }
 } catch(e) {}
 }

 function renderAttackLines(svg, attacks) {
 const g = document.getElementById('attack-lines');
 const pg = document.getElementById('attack-particles');
 if (!g || !pg) return;
 _lastAttacks = attacks || [];
 g.innerHTML = '';
 pg.innerHTML = '';

 // Deduplicate by src->dst
 const seen = new Set();
 const unique = [];
 for (const a of attacks) {
 const key = `${a.src_lat},${a.src_lon}-${a.dst_lat},${a.dst_lon}`;
 if (!seen.has(key)) { seen.add(key); unique.push(a); }
 }

 for (const a of unique.slice(0, 30)) {
 const sev = SEV_PALETTE[a.severity] ? a.severity : 'info';
 if (_hiddenSevs[sev]) continue;  // switched off from the legend
 const color = SEV_PALETTE[sev];
 const width = SEV_WIDTH[sev];
 const x1 = lonToX(a.src_lon), y1 = latToY(a.src_lat);
 const x2 = lonToX(a.dst_lon), y2 = latToY(a.dst_lat);
 if (!isFinite(x1) || !isFinite(y1) || !isFinite(x2) || !isFinite(y2)) continue;

 // Curved attack line
 const mx = (x1 + x2) / 2;
 const my = (y1 + y2) / 2 - Math.abs(x2 - x1) * 0.15;

 // One <g data-sev> per attack. Grouping is what lets a whole severity be
 // filtered at once (legend click) and hidden from the DOM rather than
 // merely dimmed, so "hidden" is observable rather than a styling accident.
 const grp = document.createElementNS('http://www.w3.org/2000/svg', 'g');
 grp.setAttribute('data-sev', sev);
 grp.classList.add('attack-group');

 const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
 path.setAttribute('d', `M${x1},${y1} Q${mx},${my} ${x2},${y2}`);
 path.setAttribute('fill', 'none');
 path.setAttribute('stroke', color);
 path.setAttribute('stroke-width', width);
 path.setAttribute('stroke-opacity', '0.9');
 // A presentation attribute, not CSS only: this is the animated dash that
 // gives the line its motion, and it is read back as an attribute.
 path.setAttribute('stroke-dasharray', '6 4');
 // The glow keyframes paint with currentColor, so the halo follows the
 // severity colour instead of needing one filter per severity.
 path.style.color = color;
 path.classList.add('attack-line-animated');
 grp.appendChild(path);

 // Fade the line in as it is drawn.
 const fade = document.createElementNS('http://www.w3.org/2000/svg', 'animate');
 fade.setAttribute('attributeName', 'stroke-opacity');
 fade.setAttribute('values', '0;0.9;0.9');
 fade.setAttribute('dur', '1.2s');
 fade.setAttribute('begin', '0s');
 fade.setAttribute('fill', 'freeze');
 path.appendChild(fade);

 // Animated particle travelling the line. Lives inside the severity group
 // so hiding one severity hides its particle too.
 const particle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
 particle.setAttribute('r', '3');
 particle.setAttribute('fill', color);
 particle.setAttribute('filter', 'url(#attack-glow)');
 const anim = document.createElementNS('http://www.w3.org/2000/svg', 'animateMotion');
 anim.setAttribute('dur', `${2 + Math.random()}s`);
 anim.setAttribute('repeatCount', 'indefinite');
 anim.setAttribute('begin', '0s');
 anim.setAttribute('path', `M${x1},${y1} Q${mx},${my} ${x2},${y2}`);
 particle.appendChild(anim);
 grp.appendChild(particle);

 // Origin marker, pulsing outward as the attack leaves.
 const srcPulse = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
 srcPulse.setAttribute('cx', x1);
 srcPulse.setAttribute('cy', y1);
 srcPulse.setAttribute('fill', 'none');
 srcPulse.setAttribute('stroke', color);
 srcPulse.setAttribute('stroke-width', '1');
 srcPulse.setAttribute('r', '2');
 const srcAnim = document.createElementNS('http://www.w3.org/2000/svg', 'animate');
 srcAnim.setAttribute('attributeName', 'r');
 srcAnim.setAttribute('values', '2;7');
 srcAnim.setAttribute('dur', '2s');
 srcAnim.setAttribute('begin', '0s');
 srcAnim.setAttribute('repeatCount', 'indefinite');
 srcPulse.appendChild(srcAnim);
 grp.appendChild(srcPulse);

 // Destination pulse
 const pulse = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
 pulse.setAttribute('cx', x2);
 pulse.setAttribute('cy', y2);
 pulse.setAttribute('fill', color);
 pulse.setAttribute('r', '4');
 pulse.setAttribute('opacity', '0.7');
 pulse.classList.add('threat-dot-pulse');
 const pulseAnim = document.createElementNS('http://www.w3.org/2000/svg', 'animate');
 pulseAnim.setAttribute('attributeName', 'r');
 pulseAnim.setAttribute('values', '4;8');
 pulseAnim.setAttribute('dur', '2s');
 pulseAnim.setAttribute('begin', '0s');
 pulseAnim.setAttribute('repeatCount', 'indefinite');
 pulse.appendChild(pulseAnim);
 grp.appendChild(pulse);

 g.appendChild(grp);
 }
 }

 // Re-render the current attacks with the legend's severity filter applied.
 // Re-rendering (rather than toggling a class) is deliberate: a hidden
 // severity leaves the DOM entirely, so nothing downstream can still find it.
 function applySeverityFilter() {
   const svg = document.getElementById('threat-map');
   if (svg) renderAttackLines(svg, _lastAttacks);
 }

 // Render an injected snapshot through exactly the code path the live poller
 // uses, without waiting on HTTP. This is the seam the E2E map suite drives so
 // it can assert on the real renderer deterministically instead of racing a
 // five-second poll.
 function scheduleMapRender(attacks, points, stats) {
   requestAnimationFrame(function() {
     const svg = document.getElementById('threat-map');
     if (!svg) return;
     renderAttackLines(svg, attacks || []);
     renderThreatDots(svg, points || []);
     if (stats) updateMapStats(stats);
     recordAttackRates(points || []);
     updateAttackRateReadout();
     updateMapLegend(attacks || [], points || []);
     updateAttackerClocks(attacks || []);
   });
 }

 // Store raw points for click-to-investigate
 let _rawPoints = [];

 function showThreatDetail(cc, points) {
   const panel = document.getElementById('threat-detail-panel');
   const title = document.getElementById('tdp-title');
   const content = document.getElementById('tdp-content');
   if (!panel || !content) return;
   panel.style.display = 'block';
   const flag = CC_FLAGS[cc] || '';
   if (title) title.textContent = flag + ' ' + cc + ' Threat Intelligence';
   // Aggregate stats for this country
   const total = points.length;
   const severities = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
   const ips = new Set();
   const orgs = new Set();
   const protocols = new Set();
   const threatTypes = new Set();
   const classifications = new Set();
   let totalConfidence = 0;
   let latestPoint = points[0];
   for (const p of points) {
     const sev = p.severity || 'info';
     severities[sev] = (severities[sev] || 0) + 1;
     if (p.src_ip) ips.add(p.src_ip);
     if (p.src_org) orgs.add(p.src_org);
     if (p.protocol) protocols.add(p.protocol);
     if (p.threat_type) threatTypes.add(p.threat_type);
     if (p.classification) classifications.add(p.classification);
     totalConfidence += p.confidence || 0;
     if (!latestPoint || p.timestamp > latestPoint.timestamp) latestPoint = p;
   }
   const avgConf = (totalConfidence / total * 100).toFixed(1);
   const sevColors = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#3b82f6', info: '#6b7280' };
   // Build detail HTML
   let html = '';
   // Basic info
   html += '<div class="tdp-row"><span class="tdp-label">Country</span><span class="tdp-value">' + flag + ' ' + cc + '</span></div>';
   html += '<div class="tdp-row"><span class="tdp-label">Total Attacks</span><span class="tdp-value" style="color:#ef4444">' + total + '</span></div>';
   html += '<div class="tdp-row"><span class="tdp-label">Avg Confidence</span><span class="tdp-value">' + avgConf + '%</span></div>';
   html += '<div class="tdp-row"><span class="tdp-label">Unique IPs</span><span class="tdp-value">' + ips.size + '</span></div>';
   // Severity breakdown
   html += '<div class="tdp-section"><div class="tdp-section-title">Severity Breakdown</div>';
   for (const [sev, count] of Object.entries(severities)) {
     if (count === 0) continue;
     const color = sevColors[sev] || '#6b7280';
     const pct = (count / total * 100).toFixed(0);
     html += '<span class="tdp-badge" style="background:' + color + '20;color:' + color + ';border:1px solid ' + color + '40">' + sev.toUpperCase() + ': ' + count + ' (' + pct + '%)</span>';
   }
   html += '</div>';
   // Threat types
   if (threatTypes.size > 0) {
     html += '<div class="tdp-section"><div class="tdp-section-title">Threat Types</div>';
     html += '<div style="display:flex;flex-wrap:wrap;gap:3px">';
     for (const tt of threatTypes) {
       html += '<span class="tdp-badge" style="background:rgba(239,68,68,0.1);color:#f88;border:1px solid rgba(239,68,68,0.2)">' + tt.replace(/_/g, ' ') + '</span>';
     }
     html += '</div></div>';
   }
   // Protocols & Ports
   if (latestPoint) {
     html += '<div class="tdp-section"><div class="tdp-section-title">Network Indicators</div>';
     html += '<div class="tdp-row"><span class="tdp-label">Protocols</span><span class="tdp-value">' + (protocols.size > 0 ? Array.from(protocols).join(', ') : 'N/A') + '</span></div>';
     if (latestPoint.dst_port) html += '<div class="tdp-row"><span class="tdp-label">Target Port</span><span class="tdp-value">' + latestPoint.dst_port + '</span></div>';
     if (latestPoint.src_ip) html += '<div class="tdp-row"><span class="tdp-label">Sample IP</span><span class="tdp-value" style="font-family:monospace">' + latestPoint.src_ip + '</span></div>';
     if (latestPoint.dst_ip) html += '<div class="tdp-row"><span class="tdp-label">Target</span><span class="tdp-value" style="font-family:monospace">' + latestPoint.dst_ip + '</span></div>';
   }
   // Organization
   if (orgs.size > 0) {
     html += '<div class="tdp-section"><div class="tdp-section-title">Hosting / ASN</div>';
     for (const org of orgs) {
       html += '<div style="font-size:0.55rem;color:var(--text-secondary);padding:1px 0">' + org + '</div>';
     }
     html += '</div>';
   }
   // MITRE ATT&CK mapping
   html += '<div class="tdp-section"><div class="tdp-section-title">MITRE ATT&CK</div>';
   const mitreMap = {
     'c2_beacon': 'T1071 - Application Layer Protocol',
     'malware': 'T1204 - User Execution',
     'data_exfiltration': 'T1041 - Exfiltration Over C2 Channel',
     'phishing': 'T1566 - Phishing',
     'brute_force': 'T1110 - Brute Force',
     'scanner': 'T1046 - Network Service Discovery',
     'suspicious_conn': 'T1095 - Non-Application Layer Protocol',
     'credential_theft': 'T1003 - OS Credential Dumping',
   };
   for (const tt of threatTypes) {
     const mitre = mitreMap[tt];
     if (mitre) {
       html += '<div style="font-size:0.55rem;color:var(--text-secondary);padding:1px 0;font-family:monospace">' + mitre + '</div>';
     }
   }
   if (threatTypes.size === 0) {
     html += '<div style="font-size:0.55rem;color:var(--text-muted)">No MITRE mapping available</div>';
   }
   html += '</div>';
   content.innerHTML = html;
 }

 function renderThreatDots(svg, points) {
 const g = document.getElementById('threat-dots');
 if (!g) return;
 g.innerHTML = '';
 _rawPoints = points; // Store for click handler

 // Aggregate by country
 const byCountry = {};
 for (const p of points) {
 const cc = p.country || 'XX';
 if (!byCountry[cc]) byCountry[cc] = { count: 0, lat: p.lat, lon: p.lon, severity: p.severity || 'medium', points: [] };
 byCountry[cc].count++;
 byCountry[cc].points.push(p);
 }

 for (const [cc, data] of Object.entries(byCountry)) {
 const x = lonToX(data.lon), y = latToY(data.lat);
 if (!isFinite(x) || !isFinite(y)) continue;

 const color = COUNTRY_COLORS[cc] || '#ff4444';
 const size = Math.min(8, 3 + data.count * 0.5);

 // Glow background
 const glow = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
 glow.setAttribute('cx', x);
 glow.setAttribute('cy', y);
 glow.setAttribute('r', size * 2);
 glow.setAttribute('fill', 'url(#glow-red)');
 glow.setAttribute('opacity', '0.3');
 g.appendChild(glow);

 // Main dot
 const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
 dot.setAttribute('cx', x);
 dot.setAttribute('cy', y);
 dot.setAttribute('r', size);
 dot.setAttribute('fill', color);
 dot.setAttribute('stroke', color);
 dot.setAttribute('stroke-width', '1');
 dot.setAttribute('stroke-opacity', '0.5');
 dot.setAttribute('opacity', '0.9');
 dot.setAttribute('data-country', cc);
 dot.setAttribute('data-count', data.count);
 dot.style.cursor = 'pointer';

 // Tooltip on hover
 dot.addEventListener('mouseenter', function(e) {
 let tip = document.querySelector('.map-tooltip');
 if (!tip) {
 tip = document.createElement('div');
 tip.className = 'map-tooltip';
 document.getElementById('threat-map-container').appendChild(tip);
 }
 tip.innerHTML = `<strong>${cc}</strong> - ${data.count} threats<br>${data.severity}`;
 tip.style.left = (e.offsetX + 10) + 'px';
 tip.style.top = (e.offsetY - 30) + 'px';
 tip.style.display = 'block';
 });
 dot.addEventListener('mouseleave', function() {
 const tip = document.querySelector('.map-tooltip');
 if (tip) tip.style.display = 'none';
 });

 // Click to investigate
 dot.addEventListener('click', function() {
 showThreatDetail(cc, data.points);
 });

 g.appendChild(dot);

 // Count label
 if (data.count > 2) {
 const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
 text.setAttribute('x', x);
 text.setAttribute('y', y - size - 3);
 text.setAttribute('text-anchor', 'middle');
 text.setAttribute('fill', color);
 text.setAttribute('font-size', '8');
 text.setAttribute('font-weight', 'bold');
 text.textContent = data.count;
 g.appendChild(text);
 }
 }
 }

 function updateMapStats(stats) {
 const te = document.getElementById('map-threats');
 const co = document.getElementById('map-countries');
 const bl = document.getElementById('map-blocked');
 if (te) te.textContent = stats.total_events || stats.suspicious_events || 0;
 if (co) co.textContent = stats.unique_source_countries || stats.unique_countries || 0;
 if (bl) bl.textContent = stats.suspicious_events || 0;
 }

 // World clocks for attacker timezones
 let _lastAttackerData = [];
 function updateAttackerClocks(attacks) {
   const container = document.getElementById('attacker-clocks');
   const list = document.getElementById('clock-list');
   if (!container || !list) return;
   // Use stored data if called from the 1-second interval
   if (attacks.length === 0 && _lastAttackerData.length > 0) attacks = _lastAttackerData;
   if (attacks.length === 0) { container.style.display = 'none'; return; }
   _lastAttackerData = attacks;
   // Collect unique attacker countries with severity
   const countryMap = {};
   for (const a of attacks) {
     const cc = a.src_country || 'XX';
     if (!countryMap[cc]) {
       countryMap[cc] = { cc: cc, count: 0, severity: 'low' };
     }
     countryMap[cc].count++;
     const sev = a.severity || 'low';
     if (sev === 'critical') countryMap[cc].severity = 'critical';
     else if (sev === 'high' && countryMap[cc].severity !== 'critical') countryMap[cc].severity = 'high';
     else if (sev === 'medium' && countryMap[cc].severity !== 'critical' && countryMap[cc].severity !== 'high') countryMap[cc].severity = 'medium';
   }
   const countries = Object.values(countryMap).filter(c => c.cc !== 'XX').slice(0, 8);
   if (countries.length === 0) {
     container.style.display = 'none';
     return;
   }
   container.style.display = 'flex';
   const sevColors = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#3b82f6' };
   const now = new Date();
   list.innerHTML = countries.map(c => {
     const tz = COUNTRY_TZ[c.cc] || 'UTC';
     const flag = CC_FLAGS[c.cc] || '';
     let timeStr;
     try {
       timeStr = now.toLocaleTimeString('en-US', { timeZone: tz, hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
     } catch(e) {
       timeStr = '--:--:--';
     }
     const sevColor = sevColors[c.severity] || '#3b82f6';
     return '<div class="attacker-clock-item">'
       + '<span class="clock-severity" style="background:' + sevColor + '"></span>'
       + '<span class="clock-flag">' + flag + '</span>'
       + '<span class="clock-city">' + c.cc + '</span>'
       + '<span class="clock-time">' + timeStr + '</span>'
       + '<span style="color:var(--text-muted);font-size:0.45rem">×' + c.count + '</span>'
       + '</div>';
   }).join('');
 }

 // Per-severity 60s attack-rate windows feeding the legend sparklines.
 // Each severity keeps an AttackRateWindow bucketed by suspicious-point
 // timestamps, so the legend can show (and hover over) exact attacks/s.
 const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
 const SEV_PALETTE = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#3b82f6', info: '#22c55e' };
 // Stroke width per severity, strictly ordered critical → info so the map
 // reads severity at a glance instead of painting every line the same.
 const SEV_WIDTH = { critical: 3.2, high: 2.6, medium: 2.0, low: 1.5, info: 1.0 };
 let _sevWindows = {};
 // Severities the analyst has switched off from the legend.
 let _hiddenSevs = {};
 // Attacks from the last render, so a legend toggle can re-filter without a
 // network round-trip.
 let _lastAttacks = [];
 let _attackReadout = null;  // overlay "Attacks/s" readout (static/modules/attackreadout.js)
 let _legendTip = null;
 // Slots the visible sparkline was last rendered from, per severity. The hover
 // tooltip reads these rather than the live window, so the number it reports
 // always describes the point being hovered.
 let _legendSlots = {};

 // This module owns the live legend; threatmap.js should not overwrite it.
 window._socMapLegend = true;
 // The map data-update seam. core.js is the live renderer, so it publishes the
 // same global name threatmap.js used to expose; there is exactly one
 // implementation behind both aliases.
 window._scheduleMapRender = scheduleMapRender;
 window._threatMapUpdate = scheduleMapRender;

 function ensureAttackRateModule() {
   if (typeof window.AttackRateWindow !== 'undefined'
       && typeof window.AttackRateReadout !== 'undefined') return true;
   if (!document.getElementById('attackrate-script')) {
     const s = document.createElement('script');
     s.id = 'attackrate-script';
     s.src = '/static/modules/attackrate.js?v=' + Date.now();
     document.head.appendChild(s);
   }
   // The overlay readout is kept in its own module so it can be unit tested
   // headlessly against a stubbed #map-pps element; it takes AttackRateWindow
   // by injection rather than reaching for the global itself.
   if (typeof window.AttackRateReadout === 'undefined' && !document.getElementById('attackreadout-script')) {
     const r = document.createElement('script');
     r.id = 'attackreadout-script';
     r.src = '/static/modules/attackreadout.js?v=' + Date.now();
     document.head.appendChild(r);
   }
   return false;
 }

 // Feed suspicious map points (they carry per-event timestamps) into
 // per-severity 60s windows. Repeated snapshots are de-duplicated by the
 // window's watermark, so polling every 5s does not double count. The same
 // pass also feeds the one overall window behind the "Attacks/s" readout.
 function recordAttackRates(points) {
   if (!ensureAttackRateModule() || !points || !points.length) return;
   const perSev = {};
   for (let i = 0; i < points.length; i++) {
     const p = points[i];
     if (!p.is_suspicious) continue;
     const sev = p.severity || 'low';
     const ts = p.timestamp || (Date.now() / 1000);
     if (!perSev[sev]) perSev[sev] = [];
     perSev[sev].push(ts);
   }
   const ARW = window.AttackRateWindow;
   if (!_attackReadout) {
     _attackReadout = new window.AttackRateReadout({ windowSeconds: 60, AttackRateWindow: ARW });
   }
   // The same snapshot feeds the overlay readout, which does its own
   // suspicious-only filtering, so "which arrivals count" is decided once.
   _attackReadout.record(points);
   Object.keys(perSev).forEach(sev => {
     if (!_sevWindows[sev]) _sevWindows[sev] = new ARW({ windowSeconds: 60 });
     _sevWindows[sev].push(perSev[sev]);
   });
 }

 // Overlay "Attacks/s": a trailing 60s mean rather than the newest second's
 // count, so one burst can't spike the readout, and it decays on its own when
 // the attacks stop instead of freezing at the last burst.
 function updateAttackRateReadout() {
   if (!_attackReadout) return;
   _attackReadout.render();
 }

 function severityCountFrom(attacks, sev) {
   let n = 0;
   (attacks || []).forEach(a => { if ((a.severity || 'low') === sev) n++; });
   return n;
 }

 function legendSparkPath(values) {
   // polyline `points` takes bare coordinate pairs, not an M/L path.
   if (!values || !values.length) return '';
   const W = 90, H = 22, pad = 2;
   let max = 1;
   values.forEach(v => { if (v > max) max = v; });
   const colW = values.length > 1 ? W / (values.length - 1) : W;
   const pts = values.map((v, j) => {
     const x = values.length > 1 ? j * colW : colW / 2;
     const y = H - pad - (v / max) * (H - pad * 2);
     return x.toFixed(1) + ',' + y.toFixed(1);
   });
   return pts.join(' ');
 }

 function legendTipEl() {
   if (!_legendTip) {
     _legendTip = document.createElement('div');
     _legendTip.className = 'map-legend-tip';
     _legendTip.style.display = 'none';
     document.body.appendChild(_legendTip);
   }
   return _legendTip;
 }

 function hideLegendTip() {
   if (_legendTip) _legendTip.style.display = 'none';
 }

 function showLegendTip(sev, entry, clientX, clientY) {
   if (!entry) return;
   const tip = legendTipEl();
   const d = new Date(entry.second * 1000);
   const pad = n => String(n).padStart(2, '0');
   const time = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
   tip.innerHTML =
     `<div style="color:${SEV_PALETTE[sev] || '#888'};font-weight:700">● ${sev.toUpperCase()}</div>` +
     `<div>${entry.count} attack${entry.count === 1 ? '' : 's'}/s</div>` +
     `<div class="map-legend-tip-time">at ${time}</div>`;
   tip.style.display = 'block';
   const w = tip.offsetWidth, h = tip.offsetHeight;
   tip.style.left = Math.max(4, Math.min(clientX + 12, window.innerWidth - w - 8)) + 'px';
   tip.style.top = Math.max(4, Math.min(clientY + 12, window.innerHeight - h - 8)) + 'px';
 }

 function attachLegendHover() {
   const legend = document.getElementById('map-legend');
   if (!legend || legend.__socHover) return;
   legend.__socHover = true;
   legend.addEventListener('mousemove', e => {
     const spark = e.target && e.target.closest ? e.target.closest('.legend-spark') : null;
     const row = spark && spark.parentElement;
     if (!row) { hideLegendTip(); return; }
     const sev = row.getAttribute('data-sev');
     // Index into the same dense series the sparkline draws — indexing the
     // sparse snapshot() instead reported a neighbouring second, so hovering a
     // point drawn at the zero baseline claimed attacks that never happened.
     const slots = _legendSlots[sev];
     if (!slots || !slots.length) return;
     const rect = spark.getBoundingClientRect();
     const n = slots.length;
     const step = n > 1 ? rect.width / (n - 1) : rect.width;
     const idx = Math.max(0, Math.min(n - 1, Math.round((e.clientX - rect.left) / step)));
     showLegendTip(sev, slots[idx], e.clientX, e.clientY);
   });
   legend.addEventListener('mouseleave', hideLegendTip);
   // Click a severity row to switch that severity off and on. The listener sits
   // on #map-legend, not on the rows, because updateMapLegend replaces the rows
   // wholesale on every poll.
   legend.addEventListener('click', e => {
     const row = e.target && e.target.closest ? e.target.closest('.map-legend-item[data-sev]') : null;
     if (!row) return;
     const sev = row.getAttribute('data-sev');
     if (_hiddenSevs[sev]) { delete _hiddenSevs[sev]; } else { _hiddenSevs[sev] = true; }
     row.classList.toggle('legend-hidden', !!_hiddenSevs[sev]);
     applySeverityFilter();
   });
 }

 function updateMapLegend(attacks, points) {
   const legend = document.getElementById('map-legend');
   if (!legend) return;
   hideLegendTip();
   // Only rewrite when there is something to show; otherwise keep the
   // static fragment legend rather than clearing it.
   const hasData = (attacks && attacks.length) || (points && points.length) || Object.keys(_sevWindows).length;
   if (!hasData) return;

   const present = {};
   (attacks || []).forEach(a => { present[a.severity || 'low'] = true; });
   Object.keys(_sevWindows).forEach(s => { present[s] = true; });
   _legendSlots = {};
   const rows = SEV_ORDER.filter(s => present[s] || s !== 'info')
     .map(sev => {
       const w = _sevWindows[sev];
       const total = w ? w.total() : severityCountFrom(attacks, sev);
       const color = SEV_PALETTE[sev] || '#888';
       const slots = w ? w.slots(60) : [];
       _legendSlots[sev] = slots;
       const spark = slots.length ? `<svg class="legend-spark" width="90" height="22" viewBox="0 0 90 22">`
         + `<polyline fill="none" stroke="${color}" stroke-width="1.5" stroke-linejoin="round" points="${legendSparkPath(slots.map(s => s.count))}"/></svg>` : '';
       const name = sev.charAt(0).toUpperCase() + sev.slice(1);
       return `<div class="map-legend-item${_hiddenSevs[sev] ? ' legend-hidden' : ''}" data-sev="${sev}">`
         + `<span class="map-legend-dot" style="background:${color}"></span>`
         + `<span class="map-legend-name">${name}</span>`
         + spark
         + `<span class="map-legend-count">${total}</span>`
         + `</div>`;
     });
   legend.innerHTML = rows.join('')
     // Footer total. Counts every attack the map was given, not only the visible
     // ones, so hiding a severity never reads as data disappearing.
     + `<div class="map-legend-total">Total attacks `
     + `<span class="map-legend-total-count">${(attacks || []).length}</span></div>`;
   attachLegendHover();
 }

 // Intel ticker
 var lastIntelUpdate = 0;
 var INTEL_INTERVAL = 8000;
 var _seenIOCIds = new Set();

 function formatIOCTime(ts) {
   if (!ts) return '';
   var d = new Date(ts * 1000);
   var h = d.getHours().toString().padStart(2, '0');
   var m = d.getMinutes().toString().padStart(2, '0');
   var s = d.getSeconds().toString().padStart(2, '0');
   return h + ':' + m + ':' + s;
 }

 function renderIOCEntry(ioc) {
   var sevColors = { 4: '#ef4444', 3: '#f97316', 2: '#eab308', 1: '#3b82f6', 0: '#6b7280' };
   var sev = ioc.threat_level || ioc.level || 0;
   var color = sevColors[sev] || '#6b7280';
   var type = (ioc.ioc_type || ioc.type || 'ip').replace('ip_address', 'ip').replace('domain_name', 'domain').replace('url_address', 'url');
   if (type.length > 6) type = type.substring(0, 6);
   var value = ioc.value || ioc.indicator || '?';
   var threat = ioc.threat_type || ioc.category || '';
   var time = formatIOCTime(ioc.first_seen || ioc.created_at || ioc.timestamp);
   return '<div class="ioc-entry">'
     + '<span class="ioc-severity" style="background:' + color + '"></span>'
     + '<span class="ioc-type">' + type.toUpperCase() + '</span>'
     + '<span class="ioc-value">' + value + '</span>'
     + (threat ? '<span class="ioc-threat">' + threat.replace(/_/g, ' ') + '</span>' : '')
     + (time ? '<span class="ioc-time">' + time + '</span>' : '')
     + '</div>';
 }

 function updateIntelTicker() {
   var now = Date.now();
   if (now - lastIntelUpdate < INTEL_INTERVAL) return;
   lastIntelUpdate = now;
   var tickerEl = document.getElementById('intel-ticker-content');
   var statsEl = document.getElementById('intel-ticker-stats');
   var countEl = document.getElementById('map-intel-count');
   if (!tickerEl) return;

   // Fetch stats for header
   fetch('/api/threat-intel/stats').then(function(r) { return r.json(); }).then(function(stats) {
     var known = stats.known_malicious_ips || 0;
     var custom = stats.custom_iocs || 0;
     var mitre = stats.mitre_techniques || 0;
     if (statsEl) {
       var parts = [];
       if (known > 0) parts.push(known + ' IPs');
       if (custom > 0) parts.push(custom + ' IOCs');
       if (mitre > 0) parts.push(mitre + ' MITRE');
       statsEl.textContent = parts.join(' | ');
     }
     if (countEl) {
       var total = known + custom;
       if (total > 0) {
         countEl.textContent = total + ' IOCs';
         countEl.style.display = 'inline';
       }
     }
   }).catch(function() {});

   // Fetch individual IOCs for the scrollable list
   fetch('/api/threat-intel/iocs?limit=15').then(function(r) { return r.json(); }).then(function(data) {
     var iocs = data.iocs || data || [];
     if (!Array.isArray(iocs)) iocs = [];
     if (iocs.length === 0) {
       tickerEl.innerHTML = '<div style="color:var(--text-muted);padding:2px 0">No IOCs loaded yet. Generate demo data or add custom IOCs.</div>';
       return;
     }
     // Render entries (newest first)
     var html = '';
     var count = 0;
     for (var i = 0; i < iocs.length && count < 10; i++) {
       var ioc = iocs[i];
       html += renderIOCEntry(ioc);
       count++;
     }
     tickerEl.innerHTML = html;
   }).catch(function() {
     tickerEl.innerHTML = '<div style="color:var(--text-muted)">Connecting to threat feeds...</div>';
   });
 }

 // Initialize and poll — small delay to let page settle
 setTimeout(function() { updateThreatMap(); updateIntelTicker(); }, 2000);
 setInterval(updateThreatMap, MAP_INTERVAL);
 setInterval(updateIntelTicker, INTEL_INTERVAL);
 // Update attacker clocks every second for live time display
 setInterval(function() {
   if (_lastAttackerData.length > 0) updateAttackerClocks([]);
 }, 1000);

 // Dashboard Health Check — polls every 30s, auto-refreshes on errors
 var HEALTH_INTERVAL = 30000;
 var _healthErrorCount = 0;
 var _healthRefreshTimer = null;

 function checkDashboardHealth() {
   fetch('/api/dashboard/health', {credentials: 'include'})
     .then(function(r) { return r.json(); })
     .then(function(data) {
       var panel = document.getElementById('health-panel');
       var overallEl = document.getElementById('health-overall');
       var errorEl = document.getElementById('health-error');
       var timeEl = document.getElementById('health-time');
       if (!panel || !overallEl) return;

       // Update overall status
       var overall = data.overall || 'unknown';
       overallEl.textContent = overall.toUpperCase();
       overallEl.style.background = overall === 'healthy' ? 'var(--success)' : overall === 'degraded' ? 'var(--medium)' : 'var(--critical)';
       panel.className = overall === 'healthy' ? '' : overall === 'degraded' ? 'transitioning' : 'error-state';

       // Update each subsystem dot
       var checks = data.checks || {};
       var mapping = {
         watchdog: 'hi-watchdog', ai_models: 'hi-ai', database: 'hi-db',
         heatmap: 'hi-heatmap', forensics: 'hi-forensics', threat_intel: 'hi-intel',
         memory: 'hi-memory'
       };
       var errors = [];
       Object.keys(mapping).forEach(function(key) {
         var el = document.getElementById(mapping[key]);
         if (!el) return;
         var check = checks[key] || {};
         var status = check.status || 'unknown';
         var dot = el.querySelector('.hi-dot');
         if (dot) {
           dot.className = 'hi-dot';
           if (status === 'error' || status === 'unhealthy') { dot.classList.add('error'); errors.push(key + ': ' + (check.error || status)); }
           else if (status === 'warning' || status === 'stopped' || status === 'degraded') { dot.classList.add('warning'); }
         }
         // Add detail text
         var detail = '';
         if (key === 'watchdog' && check.pps != null) detail = ' ' + check.pps + ' pps';
         else if (key === 'memory' && check.percent != null) detail = ' ' + check.percent + '%';
         else if (key === 'heatmap' && check.points != null) detail = ' ' + check.points + ' pts';
         el.innerHTML = '<span class="hi-dot" style="' + (dot ? dot.getAttribute('style') || '' : '') + '"></span>' + key.replace(/_/g, ' ') + detail;
         // Re-add dot class
         var newDot = el.querySelector('.hi-dot');
         if (newDot && dot) newDot.className = dot.className;
       });

       // Show/hide error banner
       if (errors.length > 0) {
         errorEl.style.display = 'block';
         errorEl.textContent = 'Issues: ' + errors.join('; ');
         _healthErrorCount++;
         // Auto-refresh on 3 consecutive errors
         if (_healthErrorCount >= 3 && !_healthRefreshTimer) {
           _healthRefreshTimer = setTimeout(function() {
             _healthRefreshTimer = null;
             _healthErrorCount = 0;
             window.location.reload();
           }, 5000);
         }
       } else {
         errorEl.style.display = 'none';
         _healthErrorCount = 0;
       }

       // Update timestamp
       if (timeEl) timeEl.textContent = new Date().toLocaleTimeString();
     })
     .catch(function() {
       var overallEl = document.getElementById('health-overall');
       if (overallEl) { overallEl.textContent = 'OFFLINE'; overallEl.style.background = 'var(--critical)'; }
       var errorEl = document.getElementById('health-error');
       if (errorEl) { errorEl.style.display = 'block'; errorEl.textContent = 'Cannot reach server — check network connection'; }
     });
 }
 // Start polling after page settles
 setTimeout(checkDashboardHealth, 3000);
 setInterval(checkDashboardHealth, HEALTH_INTERVAL);
})();

/* Auth Helper */
function authHeaders() {
 // Cookie-based auth: include credentials to send the session cookie.
 return {credentials: 'include'};
}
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

