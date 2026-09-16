/* Network Admin Watchdog */
(function() {
 var WD_INTERVAL = 3000;
 var watchdogRunning = false;

 var _wdInterval = null;
 window.startWatchdog = function(mode) {
 authFetch('/api/watchdog/start?mode=' + (mode || 'demo'), {method: 'POST'})
.then(function(r) { return r.json(); })
.then(function(d) {
 watchdogRunning = true;
 var el = document.getElementById('watchdog-status');
 if (el) { el.textContent = 'RUNNING (' + (d.mode || 'demo') + ')'; el.style.background = 'var(--success)'; }
 updateWatchdog();
 if (!_wdInterval) _wdInterval = setInterval(function() { if (watchdogRunning) updateWatchdog(); }, WD_INTERVAL);
 });
 };

 window.stopWatchdog = function() {
 authFetch('/api/watchdog/stop', {method: 'POST'})
.then(function(r) { return r.json(); })
.then(function() {
 watchdogRunning = false;
 if (_wdInterval) { clearInterval(_wdInterval); _wdInterval = null; }
 var el = document.getElementById('watchdog-status');
 if (el) { el.textContent = 'STOPPED'; el.style.background = 'var(--danger)'; }
 });
 };

 window.blockDevice = function(ip) {
 if (!confirm('Block device ' + ip + ' from the network?')) return;
 fetch('/api/watchdog/device/' + ip + '/block', {
 method: 'POST', headers: {'Content-Type': 'application/json'},
 body: JSON.stringify({reason: 'Admin action'})
 }).then(function(r) { return r.json(); }).then(function(d) {
 alert(d.status === 'blocked' ? 'Blocked ' + ip + '\n' + (d.firewall_rule || '') : 'Error: ' + JSON.stringify(d));
 updateWatchdog();
 });
 };

 window.quarantineDevice = function(ip) {
 if (!confirm('Quarantine device ' + ip + '?')) return;
 fetch('/api/watchdog/device/' + ip + '/quarantine', {
 method: 'POST', headers: {'Content-Type': 'application/json'},
 body: JSON.stringify({reason: 'Admin action'})
 }).then(function(r) { return r.json(); }).then(function(d) {
 alert(d.status === 'quarantined' ? 'Quarantined ' + ip : 'Error');
 updateWatchdog();
 });
 };

 window.unblockDevice = function(ip) {
 authFetch('/api/watchdog/device/' + ip + '/unblock', {method: 'POST'})
.then(function(r) { return r.json(); }).then(function() { updateWatchdog(); });
 };

 function updateWatchdog() {
 if (!watchdogRunning) return;
 // Stats
 authFetch('/api/watchdog/stats').then(function(r) { return r.ok ? r.json() : {}; }).then(function(s) {
 var el = document.getElementById('wd-stats');
 if (el && s.packets_captured !== undefined) el.textContent = s.packets_captured + ' pkts | ' + s.devices_discovered + ' devices | ' + s.total_alerts + ' alerts | ' + s.packets_per_second + ' pps';
 });
 // Devices
 authFetch('/api/watchdog/devices').then(function(r) { return r.json(); }).then(function(d) {
 var el = document.getElementById('device-list');
 if (!el) return;
 if (!d.devices || !d.devices.length) { el.innerHTML = '<div style="padding:4px;color:var(--muted)">No devices discovered yet...</div>'; return; }
 el.innerHTML = d.devices.map(function(dev) {
 var stateColors = {blocked:'#f44',quarantine:'#f90',threat:'#f44',suspicious:'#fa0',online:'#0f0',new:'#0af',idle:'#888',offline:'#555'};
 var color = stateColors[dev.state] || '#888';
 var riskBar = ''.repeat(Math.round(dev.risk_score * 10)) + ''.repeat(10 - Math.round(dev.risk_score * 10));
 var buttons = '';
 if (dev.state !== 'blocked') buttons = '<button onclick="blockDevice(\'' + dev.ip + '\')" style="font-size:0.55rem;padding:2px 6px;background:#f44;color:#fff;border:none;border-radius:3px;cursor:pointer;margin-left:4px">Block</button>';
 if (dev.state !== 'quarantine' && dev.state !== 'blocked') buttons += '<button onclick="quarantineDevice(\'' + dev.ip + '\')" style="font-size:0.55rem;padding:2px 6px;background:#f90;color:#fff;border:none;border-radius:3px;cursor:pointer;margin-left:2px">Quarantine</button>';
 if (dev.blocked) buttons = '<button onclick="unblockDevice(\'' + dev.ip + '\')" style="font-size:0.55rem;padding:2px 6px;background:#0a0;color:#fff;border:none;border-radius:3px;cursor:pointer;margin-left:4px">Unblock</button>';
 return '<div style="display:flex;align-items:center;padding:3px 6px;border-bottom:1px solid var(--border);gap:6px">'
 + '<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:' + color + '"></span>'
 + '<span style="min-width:110px;font-weight:600;font-size:0.65rem">' + dev.hostname + '</span>'
 + '<span style="min-width:100px;color:var(--muted);font-size:0.6rem">' + dev.ip + '</span>'
 + '<span style="min-width:70px;color:' + color + ';font-size:0.6rem;text-transform:uppercase">' + dev.state + '</span>'
 + '<span style="font-family:monospace;font-size:0.55rem;color:var(--muted)">[' + riskBar + ']</span>'
 + '<span style="font-size:0.55rem;color:var(--muted)">' + dev.total_connections + ' conns</span>'
 + buttons
 + '</div>';
 }).join('');
 });
 // Activity + Flagged + File Transfers — SINGLE fetch to avoid rate limits
 authFetch('/api/watchdog/activity?limit=100').then(function(r) { return r.json(); }).then(function(d) {
 if (!d.activity || !d.activity.length) return;
 var all = d.activity;
 var typeIcons = {download:'',browsing:'',file_transfer:'',dns:'',http:'',https:'',smtp:'',ssh:'',rdp:'',unknown:''};
 var typeColors = {download:'#3b82f6',browsing:'#10b981',file_transfer:'#8b5cf6',dns:'#eab308',http:'#eab308',https:'#eab308',smtp:'#f97316',ssh:'#06b6d4',rdp:'#ef4444',unknown:'#6b7280'};
 // --- Activity Feed (latest 20) ---
 var actEl = document.getElementById('activity-feed');
 if (actEl) {
 actEl.innerHTML = all.slice(0, 20).map(function(a) {
 var threat = a.threat ? ' <span style="color:#f44;font-weight:bold">** ' + a.threat + ' **</span>' : '';
 var icon = typeIcons[a.type] || '';
 var tColor = typeColors[a.type] || '#6b7280';
 var mb = (a.bytes >= 1048576) ? (a.bytes/1048576).toFixed(1)+'MB' : (a.bytes >= 1024) ? (a.bytes/1024).toFixed(1)+'KB' : a.bytes+'B';
 return '<div style="display:flex;align-items:center;gap:4px;padding:2px 4px;border-bottom:1px solid var(--border);color:' + (a.threat ? '#f88' : 'var(--muted)') + '">' 
 + '<span style="font-size:0.55rem;width:14px;text-align:center">' + icon + '</span>'
 + '<span style="color:var(--muted)">' + a.time_human + '</span> '
 + '<span style="color:' + tColor + ';font-weight:700;font-size:0.5rem;text-transform:uppercase;min-width:55px">' + a.type + '</span>'
 + '<span style="color:var(--info)">' + (a.src_ip || '?') + '</span> '
 + '<span style="color:var(--success)">&rarr;</span> '
 + '<span style="color:var(--warn)">' + a.dst + '</span> '
 + '<span>' + a.protocol + '</span> '
 + '<span>' + mb + '</span>' + threat
 + '</div>';
 }).join('');
 }
 // --- Flagged Traffic (threats only) ---
 var flaggedEl = document.getElementById('flagged-list');
 var flaggedCnt = document.getElementById('flagged-count');
 var threats = all.filter(function(a) { return a.threat; });
 if (flaggedCnt) flaggedCnt.textContent = threats.length;
 if (flaggedEl) {
 if (!threats.length) { flaggedEl.innerHTML = '<div style="padding:4px;color:var(--muted)">No flagged traffic detected</div>'; }
 else {
 flaggedEl.innerHTML = threats.map(function(a) {
 var sevColor = a.severity === 'critical' ? '#ef4444' : a.severity === 'high' ? '#f97316' : a.severity === 'medium' ? '#eab308' : '#22c55e';
 var score = a.threat_score || 0;
 var scoreBar = ''.repeat(Math.round(score * 10)) + ''.repeat(10 - Math.round(score * 10));
 return '<div style="display:flex;align-items:center;padding:4px 6px;border-bottom:1px solid var(--border);gap:4px;flex-wrap:wrap">'
 + '<span style="display:inline-block;width:6px;height:6px;border-radius:50%;background:' + sevColor + ';flex-shrink:0"></span>'
 + '<span style="min-width:90px;color:var(--info);font-weight:600;font-size:0.6rem">' + (a.src_ip || '?') + ':' + (a.src_port || '') + '</span>'
 + '<span style="color:var(--success);font-size:0.6rem"></span>'
 + '<span style="min-width:90px;color:var(--warn);font-weight:600;font-size:0.6rem">' + (a.dst_ip || a.dst || '?') + '</span>'
 + '<span style="color:' + sevColor + ';font-size:0.55rem;font-weight:700;text-transform:uppercase;min-width:70px">' + a.threat + '</span>'
 + '<span style="font-family:monospace;font-size:0.5rem;color:var(--muted)">[' + scoreBar + ']</span>'
 + '<span style="font-size:0.5rem;color:' + sevColor + '">' + (score * 100).toFixed(0) + '%</span>'
 + '<button onclick="adminBlockIp(\'' + (a.src_ip || '') + '\')" style="font-size:0.5rem;padding:1px 5px;background:#ef4444;color:#fff;border:none;border-radius:3px;cursor:pointer">Block</button>'
 + '<button onclick="adminIsolateIp(\'' + (a.src_ip || '') + '\')" style="font-size:0.5rem;padding:1px 5px;background:#f97316;color:#fff;border:none;border-radius:3px;cursor:pointer">Isolate</button>'
 + '<button onclick="adminInvestigate(\'' + (a.src_ip || '') + '\')" style="font-size:0.5rem;padding:1px 5px;background:#6366f1;color:#fff;border:none;border-radius:3px;cursor:pointer">Investigate</button>'
 + '</div>';
 }).join('');
 }
 }
 // --- File Transfers & Browsing ---
 var fileEl = document.getElementById('file-list');
 var fileCnt = document.getElementById('file-count');
 var fileTypeSet = {download:1,browsing:1,file_transfer:1};
 var files = all.filter(function(a) { return fileTypeSet[a.type]; });
 if (fileCnt) fileCnt.textContent = files.length;
 if (fileEl) {
 if (!files.length) { fileEl.innerHTML = '<div style="padding:4px;color:var(--muted)">No file transfers detected yet</div>'; }
 else {
 fileEl.innerHTML = files.map(function(a) {
 var icon = typeIcons[a.type] || '';
 var tColor = typeColors[a.type] || '#6b7280';
 var mb = (a.bytes >= 1048576) ? (a.bytes/1048576).toFixed(1)+'MB' : (a.bytes >= 1024) ? (a.bytes/1024).toFixed(1)+'KB' : a.bytes+'B';
 var label = a.type === 'download' ? 'DOWNLOAD' : a.type === 'browsing' ? 'BROWSE' : 'FILE XFER';
 var threatBadge = a.threat ? ' <span style="color:#ef4444;font-weight:700">THREAT</span>' : '';
 return '<div style="display:flex;align-items:center;gap:4px;padding:2px 4px;border-bottom:1px solid var(--border)">' 
 + '<span style="font-size:0.55rem;width:14px;text-align:center">' + icon + '</span>'
 + '<span style="font-size:0.5rem;font-weight:700;color:' + tColor + ';min-width:55px;text-transform:uppercase">' + label + '</span>'
 + '<span style="color:var(--info)">' + a.src_ip + '</span>'
 + '<span style="color:var(--success)"></span>'
 + '<span style="color:var(--warn)">' + a.dst + '</span>'
 + '<span>' + mb + '</span>'
 + threatBadge
 + '</div>';
 }).join('');
 }
 }
 });
 // Flows
 authFetch('/api/watchdog/flows?limit=10').then(function(r) { return r.json(); }).then(function(d) {
 var el = document.getElementById('flow-list');
 if (!el || !d.flows || !d.flows.length) return;
 el.innerHTML = d.flows.map(function(f) {
 var mb = (f.bytes / 1048576).toFixed(2);
 return '<div style="padding:2px 4px;border-bottom:1px solid var(--border)">' 
 + '<span style="color:var(--info)">' + f.src_ip + '</span> '
 + '<span style="color:var(--success)">&rarr;</span> '
 + '<span style="color:var(--warn)">' + f.dst_ip + '</span> '
 + '<span style="color:var(--muted)">' + mb + ' MB | ' + f.packets + ' pkts</span>'
 + '</div>';
 }).join('');
 });
 // Live Traffic Flow Canvas
 renderTrafficFlow();
 // Network Topology SVG
 authFetch('/api/watchdog/map').then(function(r) { return r.json(); }).then(function(d) {
 renderTopology(d);
 });
 // Packet Capture Hub status
 updateCaptureStatus();
 }

 // Traffic flow canvas animation
 var _trafficFlowData = [];
 function renderTrafficFlow() {
 var canvas = document.getElementById('traffic-flow-canvas');
 if (!canvas || !canvas.getContext) return;
 var ctx = canvas.getContext('2d');
 var W = canvas.width, H = canvas.height;
 // Add new flow entry
 authFetch('/api/watchdog/activity?limit=5').then(function(r) { return r.json(); }).then(function(d) {
 if (d.activity) d.activity.forEach(function(a) {
 _trafficFlowData.push({x: 0, y: Math.random() * H, src: a.src_ip || '', dst: a.dst_ip || a.dst || '', threat: !!a.threat, speed: 1 + Math.random() * 3, color: a.threat ? '#ef4444' : '#6366f1'});
 });
 if (_trafficFlowData.length > 40) _trafficFlowData = _trafficFlowData.slice(-40);
 });
 ctx.fillStyle = '#0a0f1a';
 ctx.fillRect(0, 0, W, H);
 // Draw admin PC
 ctx.fillStyle = '#22c55e';
 ctx.beginPath(); ctx.arc(30, H / 2, 6, 0, Math.PI * 2); ctx.fill();
 ctx.fillStyle = '#94a3b8'; ctx.font = '7px system-ui';
 ctx.fillText('ADMIN PC', 18, H / 2 + 16);
 // Draw flows
 _trafficFlowData.forEach(function(f, i) {
 f.x += f.speed;
 if (f.x > W) f.x = 0;
 ctx.fillStyle = f.color;
 ctx.globalAlpha = 0.7;
 ctx.beginPath(); ctx.arc(f.x, f.y, f.threat ? 3 : 2, 0, Math.PI * 2); ctx.fill();
 // Trail
 ctx.globalAlpha = 0.2;
 ctx.beginPath(); ctx.arc(f.x - f.speed * 3, f.y, 1.5, 0, Math.PI * 2); ctx.fill();
 ctx.globalAlpha = 1;
 });
 // Legend
 ctx.fillStyle = '#6366f1'; ctx.beginPath(); ctx.arc(W - 130, 10, 3, 0, Math.PI * 2); ctx.fill();
 ctx.fillStyle = '#94a3b8'; ctx.font = '7px system-ui'; ctx.fillText('Normal', W - 124, 13);
 ctx.fillStyle = '#ef4444'; ctx.beginPath(); ctx.arc(W - 70, 10, 3, 0, Math.PI * 2); ctx.fill();
 ctx.fillStyle = '#94a3b8'; ctx.fillText('Threat', W - 64, 13);
 }

 // Admin action functions
 window.adminBlockIp = function(ip) {
 if (!ip) return;
 var payload = {reason: 'Blocked from dashboard'};
 // Offline: queue the block so it lands once the link returns.
 if (!navigator.onLine && typeof window.queueOfflineAction === 'function') {
 window.queueOfflineAction('/api/watchdog/device/' + encodeURIComponent(ip) + '/block', payload);
 showToast('Offline — block on ' + ip + ' queued for sync', 'warn');
 return;
 }
 authFetch('/api/watchdog/device/' + encodeURIComponent(ip) + '/block', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)})
.then(function(r) { return r.json(); }).then(function(d) {
 showToast('Blocked ' + ip + ': ' + (d.status || d.message || 'done'), 'danger');
 if (watchdogRunning) updateWatchdog();
 }).catch(function() {
 // The request never reached the server (flaky link, not a bad response), so
 // keep the action instead of dropping it.
 if (typeof window.queueOfflineAction === 'function') {
 window.queueOfflineAction('/api/watchdog/device/' + encodeURIComponent(ip) + '/block', payload);
 showToast('Connection lost \u2014 block on ' + ip + ' queued for sync', 'warn');
 } else {
 showToast('Failed to block ' + ip, 'danger');
 }
 });
 };
 window.adminIsolateIp = function(ip) {
 if (!ip) return;
 var payload = {reason: 'Isolated from dashboard'};
 // Offline: queue the quarantine so it lands once the link returns.
 if (!navigator.onLine && typeof window.queueOfflineAction === 'function') {
 window.queueOfflineAction('/api/watchdog/device/' + encodeURIComponent(ip) + '/quarantine', payload);
 showToast('Offline — quarantine on ' + ip + ' queued for sync', 'warn');
 return;
 }
 authFetch('/api/watchdog/device/' + encodeURIComponent(ip) + '/quarantine', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)})
.then(function(r) { return r.json(); }).then(function(d) {
 showToast('Isolated ' + ip + ': ' + (d.status || d.message || 'done'), 'warn');
 if (watchdogRunning) updateWatchdog();
 }).catch(function() {
 if (typeof window.queueOfflineAction === 'function') {
 window.queueOfflineAction('/api/watchdog/device/' + encodeURIComponent(ip) + '/quarantine', payload);
 showToast('Connection lost \u2014 quarantine on ' + ip + ' queued for sync', 'warn');
 } else {
 showToast('Failed to isolate ' + ip, 'danger');
 }
 });
 };
 window.adminInvestigate = function(ip) {
 if (!ip) return;
 authFetch('/api/watchdog/device/' + encodeURIComponent(ip))
.then(function(r) { return r.json(); }).then(function(d) {
 var info = 'Device: ' + (d.hostname || ip) + ' | State: ' + (d.state || '?') + ' | Risk: ' + ((d.risk_score || 0) * 100).toFixed(0) + '% | Connections: ' + (d.total_connections || 0);
 showToast('Investigating ' + ip + ': ' + info, 'info');
 }).catch(function() { showToast('Failed to investigate ' + ip, 'danger'); });
 };

 // Admin & Capture Privilege Check 
 function checkAdminStatus() {
 authFetch('/api/admin/check').then(function(r) { return r.ok ? r.json() : {}; }).then(function(d) {
 var statusEl = document.getElementById('admin-status');
 var detailsEl = document.getElementById('admin-details');
 var btnElevate = document.getElementById('btn-elevate');
 var btnNpcap = document.getElementById('btn-npcap');
 if (!statusEl) return;

 if (d.can_capture_live) {
 statusEl.innerHTML = '<span style="color:#22c55e;font-weight:700">LIVE CAPTURE READY</span> — Admin privileges active, capture library available';
 statusEl.style.color = '#22c55e';
 if (btnElevate) btnElevate.style.display = 'none';
 if (btnNpcap) btnNpcap.style.display = 'none';
 } else {
 var issues = [];
 if (!d.is_admin) issues.push('No admin privileges');
 if (!d.npcap_installed && !d.wpcap_dll) issues.push('No capture library');
 statusEl.innerHTML = '<span style="color:#f59e0b;font-weight:700">DEMO MODE</span> — ' + issues.join(', ');
 statusEl.style.color = '#f59e0b';
 if (btnElevate) btnElevate.style.display = (!d.is_admin && d.os === 'Windows') ? 'inline-block' : 'none';
 if (btnNpcap) btnNpcap.style.display = (!d.npcap_installed && d.os === 'Windows') ? 'inline-block' : 'none';
 var hintEl = document.getElementById('admin-hint-content');
 if (hintEl) {
 if (d.is_admin) {
 hintEl.innerHTML = 'Admin privileges active. Live capture enabled.';
 } else {
 hintEl.innerHTML = '<div style="color:#22c55e;font-weight:700;margin-bottom:3px">How to enable live capture:</div> <div style="line-height:1.6">' + '<b>Step 1:</b> Click <b>Run as Admin</b> below (or right-click run_as_admin.bat > Run as administrator)<br>' + '<b>Step 2:</b> Approve the UAC prompt<br>' + '<b>Step 3:</b> A new server starts on <b>port 8005</b> with admin privileges<br>' + '<b>Step 4:</b> <a href="http://127.0.0.1:8005/" target="_blank" style="color:#22c55e;text-decoration:underline;font-weight:700">Click here to open Admin Dashboard (port 8005)</a></div>';
 }
 }
 }

 if (detailsEl) {
 var html = 'Admin: ' + (d.is_admin ? 'Yes' : 'No') + ' | '
 + 'Npcap: ' + (d.npcap_installed ? d.npcap_version : 'Not installed') + ' | '
 + 'Driver: ' + (d.npf_driver_running ? 'Running' : 'Stopped') + ' | '
 + 'wpcap: ' + (d.wpcap_dll ? 'Found' : 'Missing');
 detailsEl.innerHTML = html;
 }
 // Show prominent link to admin server when not admin
 if (!d.is_admin && d.os === 'Windows') {
 var panel = document.getElementById('admin-panel');
 if (panel && !document.getElementById('admin-redirect-banner')) {
 var banner = document.createElement('div');
 banner.id = 'admin-redirect-banner';
 banner.style.cssText = 'padding:10px 12px;background:#0a2e1a;border:2px solid #22c55e;border-radius:8px;margin-bottom:0.5rem;font-size:0.6rem;text-align:center';
 banner.innerHTML = '<div style="color:#22c55e;font-weight:700;font-size:0.8rem;margin-bottom:4px">ADMIN DASHBOARD AVAILABLE</div>'
 + '<div style="color:#d1fae5;margin-bottom:6px">Click Run as Admin to start the admin server on port 8005, then open the link below.</div>'
 + '<a href="http://127.0.0.1:8005/" target="_blank" style="display:inline-block;padding:8px 20px;background:#22c55e;color:#000;border-radius:6px;font-weight:700;font-size:0.7rem;text-decoration:none">OPEN ADMIN DASHBOARD (PORT 8005)</a>';
 panel.insertBefore(banner, panel.firstChild);
 }
 }
 }).catch(function() {
 var el = document.getElementById('admin-status');
 if (el) el.textContent = 'Failed to check status';
 });
 }
 window.checkAdminStatus = checkAdminStatus;

 function requestElevation() {
 showToast('Requesting Administrator privileges...', 3000);
 authFetch('/api/admin/elevate', {method: 'POST', credentials: 'include'}).then(function(r) { return r.json(); }).then(function(d) {
 if (d.status === 'already_admin') {
 showToast('Already running as Administrator!', 4000);
 checkAdminStatus();
 } else if (d.status === 'elevating') {
 var adminPort = d.admin_port || 8005;
 var adminUrl = d.admin_url || ('http://127.0.0.1:' + adminPort + '/');
 // Show rich toast with admin URL
 var toastEl = document.createElement('div');
 toastEl.style.cssText = 'position:fixed;top:12px;right:12px;background:#0a2e1a;color:#d1fae5;padding:14px 20px;border-radius:8px;border:1px solid #22c55e;font-size:13px;z-index:9999;max-width:440px;white-space:normal;box-shadow:0 4px 20px rgba(34,197,94,0.2)';
 toastEl.innerHTML = '<div style="font-weight:700;margin-bottom:6px;font-size:14px">UAC Prompt Opened</div>'
 + '<div style="margin-bottom:6px">Click YES on the UAC dialog to run as Administrator.</div>'
 + '<div style="margin-bottom:8px">Admin server will start on port <b>' + adminPort + '</b>.</div>'
 + '<a href="' + adminUrl + '" target="_blank" style="display:inline-block;padding:6px 14px;background:#22c55e;color:#000;border-radius:4px;font-weight:700;font-size:12px;text-decoration:none">Open Admin Dashboard (' + adminPort + ')</a>'
 + '<div style="font-size:11px;color:#86efac;margin-top:6px">Tip: You can also right-click run_as_admin.bat as administrator</div>';
 document.body.appendChild(toastEl);
 setTimeout(function() { if (toastEl.parentNode) toastEl.parentNode.removeChild(toastEl); }, 20000);
 } else if (d.status === 'not_windows') {
 showToast('Run with sudo: sudo python start.py', 5000);
 } else {
 var msg = d.fallback || d.message || 'Elevation not available';
 showToast(msg, 12000);
 }
 }).catch(function(e) {
 showToast('Elevation failed. Try: Right-click run_as_admin.bat > Run as administrator', 12000);
 });
 }
 window.requestElevation = requestElevation;

 function showNpcapInfo() {
 var el = document.getElementById('npcap-info');
 if (!el) return;
 if (el.style.display === 'block') { el.style.display = 'none'; return; }
 authFetch('/api/admin/install-npcap', {method: 'POST'}).then(function(r) { return r.json(); }).then(function(d) {
 if (d.steps) {
 el.innerHTML = '<div style="font-weight:700;color:var(--accent);margin-bottom:0.3rem">Npcap Installation Guide</div>'
 + d.steps.map(function(s) { return '<div style="padding:1px 0">' + s + '</div>'; }).join('')
 + '<div style="margin-top:0.3rem"><a href="' + d.download_url + '" target="_blank" style="color:var(--accent);text-decoration:underline">Download Npcap </a></div>'
 + '<div style="margin-top:0.2rem;color:var(--warn)">' + (d.note || '') + '</div>';
 el.style.display = 'block';
 }
 });
 }
 window.showNpcapInfo = showNpcapInfo;

 /* 
 Capture Onboarding Wizard
 */

 let wizardData = null;
 let wizardStep = 0;
 let wizardRefreshTimer = null;

 // ESC key closes wizard
 document.addEventListener('keydown', function(e) {
 if (e.key === 'Escape') {
 var overlay = document.getElementById('wizard-overlay');
 if (overlay && overlay.style.display !== 'none') {
 closeWizard();
 }
 }
 });

 window.startOnboardingWizard = function() {
 var overlay = document.getElementById('wizard-overlay');
 if (!overlay) return;
 overlay.style.display = 'flex';
 overlay.style.justifyContent = 'center';
 overlay.style.alignItems = 'center';
 overlay.style.background = 'rgba(0,0,0,0.7)';
 overlay.style.position = 'fixed';
 overlay.style.top = '0';
 overlay.style.left = '0';
 overlay.style.width = '100%';
 overlay.style.height = '100%';
 overlay.style.zIndex = '10000';
 wizardStep = 0;
 loadWizardData();
 // Auto-refresh every 30s while wizard is open
 clearInterval(wizardRefreshTimer);
 wizardRefreshTimer = setInterval(function() {
 var o = document.getElementById('wizard-overlay');
 if (o && o.style.display !== 'none') loadWizardData();
 }, 30000);
 };

 window.closeWizard = function() {
 var overlay = document.getElementById('wizard-overlay');
 if (overlay) overlay.style.display = 'none';
 clearInterval(wizardRefreshTimer);
 };

 function loadWizardData() {
 var stepsEl = document.getElementById('wizard-steps');
 if (stepsEl) stepsEl.innerHTML = '<div style="text-align:center;padding:2rem;color:var(--muted)"><div style="font-size:1.5rem;margin-bottom:0.5rem">Loading system checks...</div></div>';

 authFetch('/api/onboarding/status')
.then(function(r) {
 if (!r.ok) throw new Error('HTTP ' + r.status);
 return r.json();
 })
.then(function(d) {
 wizardData = d;
 renderWizard();
 })
.catch(function(err) {
 console.error('Wizard load failed:', err);
 if (stepsEl) stepsEl.innerHTML = '<div style="text-align:center;padding:2rem;color:#ef4444">Failed to load wizard data. ' + (err.message || '') + '<br><button onclick="window._reloadWizard()" style="margin-top:0.5rem;padding:4px 12px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer">Retry</button></div>';
 });
 }
 window._reloadWizard = loadWizardData;

 function renderWizard() {
 if (!wizardData) return;
 var steps = wizardData.steps;

 // Update progress bar
 var pctEl = document.getElementById('wizard-progress-pct');
 var textEl = document.getElementById('wizard-progress-text');
 var barEl = document.getElementById('wizard-progress-bar');
 if (pctEl) pctEl.textContent = wizardData.progress + '%';
 if (textEl) textEl.textContent = wizardData.completed + ' / ' + wizardData.total + ' steps complete';
 if (barEl) barEl.style.width = wizardData.progress + '%';

 // Update mode badge
 var badge = document.getElementById('wizard-mode-badge');
 if (badge) {
 var mode = wizardData.recommended_mode;
 badge.textContent = mode === 'live' ? 'READY FOR LIVE CAPTURE' : 'DEMO MODE RECOMMENDED';
 badge.style.background = mode === 'live' ? 'rgba(34,197,94,0.15)' : 'rgba(245,158,11,0.15)';
 badge.style.color = mode === 'live' ? '#22c55e' : '#f59e0b';
 }

 // Render steps
 var stepsEl = document.getElementById('wizard-steps');
 if (!stepsEl) return;
 var html = '';

 steps.forEach(function(step, i) {
 var statusColors = {
 pass: '#22c55e',
 warn: '#f59e0b',
 info: '#3b82f6',
 skip: '#6b7280',
 pending: '#6b7280',
 ready: '#22c55e',
 not_ready: '#ef4444'
 };
 var statusIcons = {
 pass: '', warn: '', info: '', skip: '—',
 pending: '', ready: '', not_ready: ''
 };
 var color = statusColors[step.status] || '#6b7280';
 var sIcon = statusIcons[step.status] || '';
 var isExpanded = (i === wizardStep);

 html += '<div class="wizard-step" style="border:1px solid ' + (isExpanded ? color : 'var(--border)') + ';border-radius:10px;margin-bottom:0.5rem;overflow:hidden;transition:all 0.3s">';

 // Step header with step number
 html += '<div onclick="wizardToggleStep(' + i + ')" style="display:flex;align-items:center;gap:0.6rem;padding:0.7rem 0.8rem;cursor:pointer;background:' + (isExpanded ? 'var(--bg-secondary)' : 'transparent') + ';border-left:3px solid ' + color + '">';
 html += '<span style="width:24px;height:24px;border-radius:50%;background:' + (isExpanded ? color : color + '20') + ';color:' + (isExpanded ? '#fff' : color) + ';display:flex;align-items:center;justify-content:center;font-size:0.65rem;font-weight:700;flex-shrink:0;transition:all 0.3s">' + (i + 1) + '</span>';
 html += '<span style="font-size:0.75rem;font-weight:600;color:var(--text);flex:1">' + step.title + '</span>';
 html += '<span style="font-size:0.65rem;color:' + color + ';font-weight:600;text-transform:uppercase;letter-spacing:0.5px">' + step.status.replace('_', ' ') + '</span>';
 html += '<span style="color:var(--muted);font-size:0.7rem;transition:transform 0.3s;transform:rotate(' + (isExpanded ? '180' : '0') + 'deg)"></span>';
 html += '</div>';

 // Step details (expanded)
 if (isExpanded) {
 html += '<div style="padding:0.6rem 0.8rem;border-top:1px solid var(--border);font-size:0.75rem;animation:fadeIn 0.2s ease">';

 // Details grid
 if (step.details && Object.keys(step.details).length > 0) {
 html += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:0.3rem;margin-bottom:0.5rem">';
 Object.entries(step.details).forEach(function(entry) {
 if (entry[0] === 'interfaces') return;
 var val = entry[1];
 if (typeof val === 'boolean') val = val ? ' Yes' : ' No';
 if (typeof val === 'object' && val !== null) val = JSON.stringify(val);
 var label = entry[0].replace(/_/g, ' ');
 html += '<div style="display:flex;justify-content:space-between;padding:3px 8px;background:var(--bg-secondary);border-radius:4px"><span style="color:var(--muted);text-transform:capitalize">' + label + '</span><span style="font-weight:600;color:var(--text)">' + val + '</span></div>';
 });
 html += '</div>';
 }

 // Interface selector (for step 5)
 if (step.id === 'iface_select' && step.details && step.details.interfaces && step.details.interfaces.length > 0) {
 html += '<div style="margin-bottom:0.5rem;padding:0.4rem;background:var(--bg-secondary);border-radius:6px">';
 html += '<div style="font-size:0.7rem;font-weight:600;color:var(--muted);margin-bottom:0.3rem">Available Interfaces:</div>';
 step.details.interfaces.forEach(function(iface) {
 var ready = iface.is_capture_ready;
 var primary = iface.is_primary;
 var borderColor = primary ? '#22c55e' : ready ? '#3b82f6' : 'var(--border)';
 var badge = primary ? '<span style="font-size:0.6rem;padding:1px 5px;background:#22c55e20;color:#22c55e;border-radius:3px;margin-left:4px">PRIMARY</span>' : '';
 html += '<div style="display:flex;align-items:center;gap:0.4rem;padding:3px 6px;border-left:2px solid ' + borderColor + ';margin-bottom:2px">';
 html += '<span style="font-size:0.65rem;font-weight:600;color:var(--text);flex:1">' + iface.name + badge + '</span>';
 html += '<span style="font-size:0.6rem;color:var(--muted)">' + (iface.ip_address || 'no IP') + ' | ' + (iface.traffic_mb || 0) + 'MB</span>';
 html += '<span style="font-size:0.6rem;color:' + (ready ? '#22c55e' : '#6b7280') + '">' + (ready ? ' Ready' : ' Offline') + '</span>';
 html += '</div>';
 });
 html += '</div>';
 }

 // Notes
 if (step.notes && step.notes.length > 0) {
 step.notes.forEach(function(note) {
 if (!note) return;
 var bgColor = step.status === 'pass' ? 'rgba(34,197,94,0.1)' : step.status === 'warn' ? 'rgba(245,158,11,0.1)' : 'var(--bg-secondary)';
 html += '<div style="padding:5px 10px;margin-bottom:4px;border-radius:5px;background:' + bgColor + ';color:var(--text);font-size:0.72rem;line-height:1.4"> ' + note + '</div>';
 });
 }

 // Action button
 if (step.action) {
 var btnColor = step.action === 'start_live' ? '#22c55e' : step.action === 'install_npcap' ? '#6366f1' : 'var(--accent)';
 html += '<button onclick="wizardStepAction(\'' + step.action + '\', \'' + (step.details.primary || '') + '\')" ';
 html += 'style="margin-top:0.4rem;padding:6px 16px;background:' + btnColor + ';color:#fff;border:none;border-radius:5px;cursor:pointer;font-size:0.72rem;font-weight:600;transition:opacity 0.2s" onmouseover="this.style.opacity=0.85" onmouseout="this.style.opacity=1">';
 html += step.action_label || step.action;
 html += '</button>';
 }

 html += '</div>';
 }

 html += '</div>';
 });

 stepsEl.innerHTML = html;

 // Update action button
 var actionBtn = document.getElementById('wizard-action-btn');
 if (actionBtn) {
 if (wizardData.ready_for_live) {
 actionBtn.textContent = 'Start Live Capture';
 actionBtn.style.background = '#22c55e';
 actionBtn.style.display = 'inline-block';
 actionBtn.onclick = function() { startWatchdog('live'); closeWizard(); showToast('Live capture started!', 'success'); };
 } else {
 actionBtn.textContent = 'Start Demo Mode';
 actionBtn.style.background = '#f59e0b';
 actionBtn.style.display = 'inline-block';
 actionBtn.onclick = function() { startWatchdog('demo'); closeWizard(); showToast('Demo capture started!', 'success'); };
 }
 }
 }

 window.wizardToggleStep = function(idx) {
 wizardStep = (wizardStep === idx) ? -1 : idx;
 renderWizard();
 };

 window.wizardStepAction = function(action, iface) {
 if (action === 'elevate') {
 showToast('Requesting Administrator privileges... Check for UAC prompt', 'info');
 requestElevation();
 // Auto-refresh after 3s to pick up admin change
 setTimeout(loadWizardData, 3000);
 } else if (action === 'install_npcap') {
 showToast('Opening Npcap download page...', 'info');
 window.open('https://npcap.com/#download', '_blank');
 // Auto-refresh after 10s to check if Npcap was installed
 setTimeout(loadWizardData, 10000);
 } else if (action === 'test_capture') {
 var testBtn = document.querySelector('[onclick*="test_capture"]');
 if (testBtn) { testBtn.textContent = ' Testing...'; testBtn.disabled = true; }
 showToast('Testing capture on ' + (iface || 'primary interface') + '...', 'info');
 authFetch('/api/onboarding/test-capture?interface=' + encodeURIComponent(iface || ''))
.then(function(r) { return r.json(); })
.then(function(d) {
 if (d.status === 'success') {
 showToast('Capture test passed! ' + d.packets_captured + ' packets captured.', 'success');
 } else {
 showToast('Capture test: ' + (d.error || d.status) + '. ' + (d.suggestion || ''), 'warning');
 }
 loadWizardData();
 })
.catch(function() { showToast('Capture test failed', 'danger'); loadWizardData(); });
 } else if (action === 'start_live') {
 showToast('Starting live capture...', 'success');
 startWatchdog('live');
 closeWizard();
 } else if (action === 'start_demo') {
 showToast('Starting demo capture...', 'info');
 startWatchdog('demo');
 closeWizard();
 }
 };

 window.wizardAction = function() {
 // Default action button handler (set dynamically in renderWizard)
 };

 // Check admin status on load
 setTimeout(checkAdminStatus, 1000);
 setInterval(checkAdminStatus, 60000);

 // Auto-start watchdog in demo mode if not already running
 setTimeout(function() {
 if (!watchdogRunning) {
 authFetch('/api/watchdog/stats').then(function(r) {
 if (!r.ok) { startWatchdog('demo'); return null; }
 return r.json();
 }).then(function(s) {
 if (!s) return;
 if (s.mode === 'stopped' || !s.running) {
 startWatchdog('demo');
 } else {
 watchdogRunning = true;
 var el = document.getElementById('watchdog-status');
 if (el) { el.textContent = 'RUNNING (' + s.mode + ')'; el.style.background = 'var(--success)'; }
 updateWatchdog();
 if (!_wdInterval) _wdInterval = setInterval(function() { if (watchdogRunning) updateWatchdog(); }, WD_INTERVAL);
 }
 }).catch(function() { startWatchdog('demo'); });
 }
 }, 1500);

 // Network Position Detection 
 function checkNetworkPosition() {
 authFetch('/api/network/position').then(function(r) {
 if (!r.ok) { throw new Error('auth failed'); }
 return r.json();
 }).then(function(d) {
 var statusEl = document.getElementById('net-position-status');
 var visEl = document.getElementById('net-position-visibility');
 if (!statusEl) return;

 var posColors = {gateway: '#22c55e', mirrored: '#22c55e', endpoint: '#f59e0b', unknown: '#ef4444'};
 var posIcons = {gateway: '', mirrored: '', endpoint: '', unknown: ''};
 var color = posColors[d.position] || '#888';
 var icon = posIcons[d.position] || '?';

 statusEl.innerHTML = '<span style="color:' + color + ';font-weight:700">' + icon + ' Position: ' + d.position.toUpperCase() + '</span>'
 + ' | IP: ' + (d.my_ip || '?') + ' | Gateway: ' + (d.gateway_ip || '?') + ' | Subnet: ' + (d.subnet || '?')
 + ' | ARP devices: ' + (d.arp_devices_visible || 0);
 statusEl.style.color = color;

 if (visEl) {
 var visColor = d.visibility === 'full' ? '#22c55e' : '#f59e0b';
 var hint = d.visibility === 'full' ? '' : '\n To see all devices: enable port mirroring on your switch or place this PC at the gateway position.';
 visEl.innerHTML = '<span style="color:' + visColor + ';font-weight:600">Visibility: ' + d.visibility.toUpperCase() + '</span> — ' + d.visibility_desc + hint;
 }

 // Store for guides
 window._positionData = d;
 }).catch(function() {
 var el = document.getElementById('net-position-status');
 if (el) el.innerHTML = '<span style="color:#888"> Network position detection requires authentication</span>';
 });
 }
 window.checkNetworkPosition = checkNetworkPosition;

 function togglePositionGuides() {
 var el = document.getElementById('net-position-guides');
 if (!el) return;
 if (el.style.display === 'block') { el.style.display = 'none'; return; }
 fetch('/api/network/position').then(function(r) { return r.json(); }).then(function(d) {
 var html = '<div style="font-weight:700;color:var(--accent);margin-bottom:0.4rem">How to See ALL LAN Traffic</div>';
 html += '<div style="font-size:0.5rem;color:var(--muted);margin-bottom:0.4rem">Your PC is currently in <strong>' + d.position + '</strong> mode. ';
 if (d.visibility === 'full') {
 html += '<span style="color:#22c55e">Full visibility - all traffic is captured.</span>';
 } else {
 html += '<span style="color:#f59e0b">Partial visibility - only own traffic captured.</span>';
 }
 html += '</div>';

 if (d.setup_guides) {
 // Port Mirroring (recommended)
 var pm = d.setup_guides.port_mirroring;
 html += '<div style="margin-bottom:0.5rem;padding:0.3rem;border-left:3px solid #22c55e;background:rgba(34,197,94,0.05);border-radius:0 4px 4px 0">';
 html += '<div style="font-weight:600;font-size:0.55rem;color:#22c55e"> RECOMMENDED: ' + pm.title + '</div>';
 html += '<div style="font-size:0.45rem;color:var(--muted);margin:0.2rem 0">' + pm.description + '</div>';
 for (var sw in pm.steps) {
 html += '<div style="font-size:0.45rem;margin-top:0.2rem"><strong style="color:var(--info)">' + sw.replace(/_/g, ' ').toUpperCase() + ':</strong></div>';
 pm.steps[sw].forEach(function(step) {
 html += '<div style="font-size:0.45rem;color:var(--muted);padding-left:0.5rem"> ' + step + '</div>';
 });
 }
 html += '</div>';

 // Gateway mode
 var gm = d.setup_guides.gateway_mode;
 html += '<div style="margin-bottom:0.5rem;padding:0.3rem;border-left:3px solid var(--info);background:rgba(99,102,241,0.05);border-radius:0 4px 4px 0">';
 html += '<div style="font-weight:600;font-size:0.55rem;color:var(--info)"> ' + gm.title + '</div>';
 html += '<div style="font-size:0.45rem;color:var(--muted);margin:0.2rem 0">' + gm.description + '</div>';
 gm.steps.forEach(function(step) {
 html += '<div style="font-size:0.45rem;color:var(--muted);padding-left:0.5rem"> ' + step + '</div>';
 });
 html += '</div>';

 // Network TAP
 var nt = d.setup_guides.network_tap;
 html += '<div style="margin-bottom:0.5rem;padding:0.3rem;border-left:3px solid #a855f7;background:rgba(168,85,247,0.05);border-radius:0 4px 4px 0">';
 html += '<div style="font-weight:600;font-size:0.55rem;color:#a855f7"> ' + nt.title + '</div>';
 html += '<div style="font-size:0.45rem;color:var(--muted);margin:0.2rem 0">' + nt.description + '</div>';
 nt.steps.forEach(function(step) {
 html += '<div style="font-size:0.45rem;color:var(--muted);padding-left:0.5rem"> ' + step + '</div>';
 });
 html += '</div>';

 // ARP spoofing
 var ap = d.setup_guides.arp_spoofing;
 html += '<div style="padding:0.3rem;border-left:3px solid #ef4444;background:rgba(239,68,68,0.05);border-radius:0 4px 4px 0">';
 html += '<div style="font-weight:600;font-size:0.55rem;color:#ef4444"> ' + ap.title + '</div>';
 html += '<div style="font-size:0.45rem;color:var(--muted);margin:0.2rem 0">' + ap.description + '</div>';
 ap.steps.forEach(function(step) {
 html += '<div style="font-size:0.45rem;color:var(--muted);padding-left:0.5rem"> ' + step + '</div>';
 });
 html += '</div>';
 }

 el.innerHTML = html;
 el.style.display = 'block';
 });
 }
 window.togglePositionGuides = togglePositionGuides;

 // Check network position on load
 setTimeout(checkNetworkPosition, 2000);
 setInterval(checkNetworkPosition, 120000);

 // File Transfer Scanner 
 function loadFileScanStats() {
 fetch('/api/filescan/stats').then(function(r) { return r.json(); }).then(function(d) {
 setText('fs-scanned', d.files_scanned || 0);
 setText('fs-threats', d.threats_found || 0);
 setText('fs-suspicious', d.suspicious_files || 0);
 setText('fs-clean', d.clean_files || 0);
 var clamEl = document.getElementById('fs-clamav');
 if (clamEl) clamEl.textContent = d.clamav_available ? 'ClamAV: Connected' : 'ClamAV: Offline (YARA rules active)';
 if (clamEl) clamEl.style.color = d.clamav_available ? '#22c55e' : '#f59e0b';
 });
 // Load scan history
 fetch('/api/filescan/history?limit=10').then(function(r) { return r.json(); }).then(function(d) {
 var el = document.getElementById('fs-history');
 if (!el) return;
 if (!d.history || !d.history.length) { el.innerHTML = '<div style="padding:4px;color:var(--muted)">No files scanned yet</div>'; return; }
 el.innerHTML = d.history.reverse().map(function(j) {
 var v = j.verdict || 'unknown';
 var vColor = v === 'malicious' ? '#ef4444' : v === 'suspicious' ? '#f59e0b' : v === 'clean' ? '#22c55e' : '#888';
 var rules = (j.matched_rules || []).slice(0, 2).join(', ');
 var t = j.transfer || {};
 return '<div style="display:flex;align-items:center;gap:4px;padding:2px 4px;border-bottom:1px solid var(--border)">'
 + '<span style="display:inline-block;width:6px;height:6px;border-radius:50%;background:' + vColor + ';flex-shrink:0"></span>'
 + '<span style="min-width:80px;font-weight:600;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + (t.file_name || '') + '">' + (t.file_name || '?') + '</span>'
 + '<span style="min-width:50px;color:var(--muted)">' + (t.file_size_human || '') + '</span>'
 + '<span style="min-width:60px;color:' + vColor + ';font-weight:700;text-transform:uppercase;font-size:0.45rem">' + v + '</span>'
 + '<span style="flex:1;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + rules + '</span>'
 + '<span style="color:var(--muted);font-size:0.45rem">' + (j.scan_engines || []).join('+') + '</span>'
 + '</div>';
 }).join('');
 });
 }
 window.loadFileScanStats = loadFileScanStats;

 function scanFileUrl() {
 var input = document.getElementById('fs-scan-url');
 if (!input || !input.value.trim()) { showToast('Enter a URL or file to scan', 'warn'); return; }
 var val = input.value.trim();
 var body = {};
 if (val.match(/^https?:\/\//)) {
 body.url = val;
 body.file_name = val.split('/').pop().split('?')[0] || 'downloaded_file';
 } else {
 body.file_name = 'pasted_content.txt';
 body.content = btoa(val);
 }
 showToast('Scanning file...', 'info');
 fetch('/api/filescan/scan', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)})
.then(function(r) { return r.json(); }).then(function(d) {
 var v = d.verdict || 'unknown';
 var color = v === 'malicious' ? 'danger' : v === 'suspicious' ? 'warn' : 'success';
 var msg = v.toUpperCase() + ': ' + (d.file_name || '?');
 if (d.matched_rules && d.matched_rules.length) msg += ' (' + d.matched_rules.slice(0, 2).join(', ') + ')';
 showToast(msg, color);
 input.value = '';
 loadFileScanStats();
 }).catch(function() { showToast('Scan failed', 'danger'); });
 }
 window.scanFileUrl = scanFileUrl;

 // Poll file scan stats
 setTimeout(loadFileScanStats, 3000);
 setInterval(loadFileScanStats, 15000);

 // Packet Capture Hub controls
 window._selectedIface = 'auto';

 function refreshInterfaces() {
 var sel = document.getElementById('iface-select');
 var statusEl = document.getElementById('iface-status');
 if (sel) {
 sel.innerHTML = '<option value="auto">Auto-detect (Recommended)</option>';
 }
 if (statusEl) statusEl.textContent = 'Scanning interfaces...';
 fetch('/api/interfaces').then(function(r) { return r.json(); }).then(function(d) {
 if (!d.interfaces) return;
 d.interfaces.forEach(function(iface) {
 if (sel && !iface.is_loopback) {
 var opt = document.createElement('option');
 var tag = iface.is_capture_ready ? ' ' : (iface.is_up ? ' ' : ' ');
 var mbps = iface.speed_mbps > 0 ? iface.speed_mbps + 'Mbps' : '';
 opt.value = iface.name;
 opt.textContent = iface.name + ' (' + iface.ip_address + ') ' + mbps + tag;
 if (iface.is_primary) opt.selected = true;
 sel.appendChild(opt);
 }
 });
 if (d.primary) window._selectedIface = d.primary;
 if (statusEl) {
 statusEl.innerHTML = '<span style="color:var(--success)"> ' + d.capture_ready + ' capture-ready</span> / ' + d.total + ' total interfaces | Primary: <strong>' + (d.primary || 'none') + '</strong>';
 }
 }).catch(function() {
 if (statusEl) statusEl.textContent = 'Failed to load interfaces';
 });
 }
 window.refreshInterfaces = refreshInterfaces;

 function testInterface() {
 var sel = document.getElementById('iface-select');
 var name = sel ? sel.value : 'auto';
 if (name === 'auto') { showToast('Select a specific interface first', 'warn'); return; }
 showToast('Testing capture on ' + name + '...', 'info');
 fetch('/api/interfaces/test/' + encodeURIComponent(name), {method: 'POST'}).then(function(r) { return r.json(); }).then(function(d) {
 if (d.status === 'success') {
 showToast('Test OK: ' + d.packets_captured + ' packets captured on ' + name + '. IPs: ' + (d.sample_ips || []).slice(0, 3).join(', '), 'success');
 } else {
 showToast('Test failed: ' + (d.error || d.status) + '. ' + (d.suggestion || ''), 'danger');
 }
 }).catch(function() { showToast('Test request failed', 'danger'); });
 }
 window.testInterface = testInterface;

 // Load interfaces on page load
 setTimeout(refreshInterfaces, 1500);
 setInterval(refreshInterfaces, 30000);

 window.startCapture = function(mode) {
 var endpoint = mode === 'live' ? '/api/capture/start' : '/api/capture/demo';
 var iface = window._selectedIface || 'auto';
 var url = endpoint + (mode === 'live' && iface !== 'auto' ? '?interface=' + encodeURIComponent(iface) : '');
 var body = mode === 'live' ? {} : {count: 200, interval: 0.05};
 authFetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)})
.then(function(r) { return r.json(); }).then(function(d) {
 showToast('Capture started on ' + (d.interface || iface) + ': ' + (d.status || 'ok'), 'success');
 updateCaptureStatus();
 }).catch(function() { showToast('Failed to start capture', 'danger'); });
 };
 window.stopCapture = function() {
 authFetch('/api/capture/stop', {method: 'POST'})
.then(function(r) { return r.json(); }).then(function(d) {
 showToast('Capture stopped: ' + (d.total_captured || 0) + ' packets', 'warn');
 updateCaptureStatus();
 }).catch(function() { showToast('Failed to stop capture', 'danger'); });
 };
 function updateCaptureStatus() {
 authFetch('/api/capture/status').then(function(r) { return r.json(); }).then(function(s) {
 var set = function(id, v) { var el = document.getElementById(id); if (el) el.textContent = v; };
 set('pc-mode', s.mode || 'idle');
 set('pc-iface', s.interface || s.mode || '--');
 set('pc-pps', (s.packets_per_second || 0).toFixed(1));
 set('pc-total', s.total_captured || 0);
 set('pc-bytes', formatBytes(s.bytes_captured || 0));
 set('pc-threats', s.total_threats || 0);
 var protos = s.protocols || {};
 set('pc-protos', Object.keys(protos).join(', ') || '--');
 set('pc-rate', (s.threat_rate || 0).toFixed(1) + '%');
 }).catch(function(){});
 // Activity metadata
 authFetch('/api/watchdog/activity?limit=50').then(function(r) { return r.json(); }).then(function(d) {
 if (!d.activity) return;
 var transfers = 0, browsing = 0, downloads = 0;
 var metaLog = [];
 d.activity.forEach(function(a) {
 var proto = (a.protocol || '').toLowerCase();
 var type = (a.type || '').toLowerCase();
 var dst = (a.dst || '').toLowerCase();
 if (type === 'file_transfer' || proto === 'ftp' || proto === 'smb' || proto === 'sftp' || type === 'upload' || a.bytes > 1048576) { transfers++; metaLog.push({time: a.time_human, type: 'Transfer', src: a.src_ip, dst: a.dst_ip || a.dst, size: a.bytes, threat: a.threat}); }
 else if (type === 'http' || type === 'https' || type === 'dns' || type === 'browsing' || proto === 'http' || proto === 'https') { browsing++; metaLog.push({time: a.time_human, type: 'Browse', src: a.src_ip, dst: a.dst_ip || a.dst, threat: a.threat}); }
 else if (type === 'download' || type === 'rdp' || type === 'ssh' || a.bytes > 102400) { downloads++; metaLog.push({time: a.time_human, type: 'Download', src: a.src_ip, dst: a.dst_ip || a.dst, size: a.bytes, threat: a.threat}); }
 });
 set('meta-transfers', transfers);
 set('meta-browsing', browsing);
 set('meta-downloads', downloads);
 var logEl = document.getElementById('meta-log');
 if (logEl && metaLog.length) {
 logEl.innerHTML = metaLog.slice(-10).map(function(m) {
 var color = m.threat ? 'var(--danger)' : 'var(--muted)';
 var sizeStr = m.size ? formatBytes(m.size) : '';
 return '<div style="padding:1px 4px;border-bottom:1px solid var(--border);color:' + color + '"><span style="color:var(--muted)">' + (m.time || '') + '</span> <b>' + m.type + '</b> ' + (m.src || '') + ' &rarr; ' + (m.dst || '') + ' ' + sizeStr + (m.threat ? ' <span style="color:var(--danger)">** THREAT **</span>' : '') + '</div>';
 }).join('');
 }
 }).catch(function(){});
 function set(id, v) { var el = document.getElementById(id); if (el) el.textContent = v; }
 function formatBytes(b) { if (b > 1048576) return (b/1048576).toFixed(1)+'MB'; if (b > 1024) return (b/1024).toFixed(1)+'KB'; return b+'B'; }
 }

 function renderTopology(data) {
 var svg = document.getElementById('topology-svg');
 if (!svg || !data || !data.nodes || !data.nodes.length) return;
 var W = 500, H = 210, cx = W / 2, cy = H / 2 - 5;
 var nodes = data.nodes;
 var edges = data.edges || [];
 // Find admin/gateway node (center it)
 var gatewayIP = '192.168.1.1';
 var hasGateway = nodes.some(function(nd) { return nd.id === gatewayIP; });
 if (!hasGateway && nodes.length > 0) {
 var sorted = nodes.slice().sort(function(a, b) { return a.id > b.id ? 1 : -1; });
 gatewayIP = sorted[0].id;
 }
 // Position nodes: gateway in center, others in a circle
 var positions = {};
 positions[gatewayIP] = {x: cx, y: cy};
 var others = nodes.filter(function(nd) { return nd.id !== gatewayIP; });
 var radius = Math.min(W, H) * 0.36;
 others.forEach(function(nd, i) {
 var angle = (i / Math.max(others.length, 1)) * 2 * Math.PI - Math.PI / 2;
 positions[nd.id] = {x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle)};
 });
 var stateColors = {blocked: '#ef4444', quarantine: '#f97316', threat: '#ef4444', suspicious: '#eab308', online: '#22c55e', new: '#3b82f6', idle: '#6b7280', offline: '#374151'};
 var svgContent = '';
 // Draw curved edges with flow particles (using CSS animation via class)
 edges.forEach(function(e, eIdx) {
 var from = positions[e.source];
 var to = positions[e.target];
 if (!from || !to) return;
 var bytes = e.bytes || 0;
 var opacity = Math.min(0.7, 0.15 + bytes / 8000);
 var thickness = Math.min(2.5, 0.8 + bytes / 5000);
 var mx = (from.x + to.x) / 2;
 var my = (from.y + to.y) / 2;
 var dx = to.x - from.x;
 var dy = to.y - from.y;
 var offset = Math.min(15, Math.sqrt(dx * dx + dy * dy) * 0.15);
 var len = Math.sqrt(dx * dx + dy * dy) || 1;
 var cx2 = mx - dy * offset / len;
 var cy2 = my + dx * offset / len;
 var edgeColor = e.threat > 0.5 ? '#ef4444' : '#6366f1';
 // Curved line using two segments to approximate a curve
 svgContent += '<line x1="' + from.x + '" y1="' + from.y + '" x2="' + cx2 + '" y2="' + cy2 + '" stroke="' + edgeColor + '" stroke-opacity="' + opacity + '" stroke-width="' + thickness + '" stroke-linecap="round"/>';
 svgContent += '<line x1="' + cx2 + '" y1="' + cy2 + '" x2="' + to.x + '" y2="' + to.y + '" stroke="' + edgeColor + '" stroke-opacity="' + opacity + '" stroke-width="' + thickness + '" stroke-linecap="round"/>';
 // Flow particle dot (will be animated by CSS)
 var px = mx - dy * offset * 0.5 / len;
 var py = my + dx * offset * 0.5 / len;
 svgContent += '<circle cx="' + px + '" cy="' + py + '" r="1.5" fill="' + edgeColor + '" class="topo-flow-dot" style="animation-delay:' + (eIdx * 0.2) + 's"/>';
 // Arrow at midpoint
 var t = 0.55;
 var ax = (1-t)*(1-t)*from.x + 2*(1-t)*t*cx2 + t*t*to.x;
 var ay = (1-t)*(1-t)*from.y + 2*(1-t)*t*cy2 + t*t*to.y;
 var t2 = 0.56;
 var ax2 = (1-t2)*(1-t2)*from.x + 2*(1-t2)*t2*cx2 + t2*t2*to.x;
 var ay2 = (1-t2)*(1-t2)*from.y + 2*(1-t2)*t2*cy2 + t2*t2*to.y;
 var angle = Math.atan2(ay2-ay, ax2-ax);
 var aS = 3.5;
 svgContent += '<circle cx="' + (ax + aS*Math.cos(angle)) + '" cy="' + (ay + aS*Math.sin(angle)) + '" r="2" fill="' + edgeColor + '" opacity="' + (opacity+0.15) + '"/>';
 });
 // Draw nodes
 nodes.forEach(function(nd) {
 var pos = positions[nd.id];
 if (!pos) return;
 var color = stateColors[nd.state] || '#6b7280';
 var isGateway = nd.id === gatewayIP;
 var isHighRisk = nd.risk >= 0.7;
 var isBlocked = nd.state === 'blocked';
 var r = isGateway ? 16 : (7 + Math.min(7, nd.risk * 10));
 // Outer glow for high-risk / threat nodes (CSS animated)
 if (isHighRisk || isBlocked) {
 svgContent += '<circle cx="' + pos.x + '" cy="' + pos.y + '" r="' + (r + 5) + '" fill="' + color + '" class="topo-pulse" style="animation-delay:' + (nd.id.charCodeAt(0) * 37 % 1000) + 'ms"/>';
 }
 // Gateway: star shape using two overlapping triangles
 if (isGateway) {
 var pts1 = [], pts2 = [];
 for (var i = 0; i < 3; i++) {
 var a1 = (i / 3) * Math.PI * 2 - Math.PI / 2;
 pts1.push((pos.x + r * Math.cos(a1)).toFixed(1) + ',' + (pos.y + r * Math.sin(a1)).toFixed(1));
 var a2 = (i / 3) * Math.PI * 2 + Math.PI / 6;
 pts2.push((pos.x + r * 0.6 * Math.cos(a2)).toFixed(1) + ',' + (pos.y + r * 0.6 * Math.sin(a2)).toFixed(1));
 }
 svgContent += '<polygon points="' + pts1.join(' ') + '" fill="#4338ca" stroke="#818cf8" stroke-width="1.5"/>';
 svgContent += '<polygon points="' + pts2.join(' ') + '" fill="#6366f1" stroke="#818cf8" stroke-width="1"/>';
 svgContent += '<text x="' + pos.x + '" y="' + (pos.y + 3) + '" text-anchor="middle" fill="#fff" font-size="8" font-weight="bold" font-family="system-ui">GW</text>';
 } else {
 // Threat glow ring
 if (nd.threats > 0) {
 svgContent += '<circle cx="' + pos.x + '" cy="' + pos.y + '" r="' + (r + 3) + '" fill="' + color + '" opacity="0.15" class="topo-glow"/>';
 }
 // Node circle with gradient-like appearance (two circles)
 svgContent += '<circle cx="' + pos.x + '" cy="' + pos.y + '" r="' + r + '" fill="' + color + '" stroke="#1e293b" stroke-width="1.2"/>';
 // Inner highlight
 svgContent += '<circle cx="' + (pos.x - r * 0.2) + '" cy="' + (pos.y - r * 0.2) + '" r="' + (r * 0.4) + '" fill="rgba(255,255,255,0.15)"/>';
 // Risk percentage inside node
 if (nd.risk > 0) {
 svgContent += '<text x="' + pos.x + '" y="' + (pos.y + 3) + '" text-anchor="middle" fill="#fff" font-size="7" font-weight="bold" font-family="monospace">' + (nd.risk * 100).toFixed(0) + '</text>';
 }
 }
 // Label below node
 var label = nd.label || nd.id.split('.').slice(-1)[0];
 svgContent += '<text x="' + pos.x + '" y="' + (pos.y + r + 11) + '" text-anchor="middle" fill="#94a3b8" font-size="7" font-family="system-ui">' + label + '</text>';
 // Threat count badge (red circle with number)
 if (nd.threats > 0 && !isGateway) {
 svgContent += '<circle cx="' + (pos.x + r - 2) + '" cy="' + (pos.y - r + 2) + '" r="6" fill="#ef4444" stroke="#0a0f1a" stroke-width="1"/>';
 svgContent += '<text x="' + (pos.x + r - 2) + '" y="' + (pos.y - r + 4.5) + '" text-anchor="middle" fill="#fff" font-size="6" font-weight="bold" font-family="monospace">' + (nd.threats > 9 ? '9+' : nd.threats) + '</text>';
 }
 });
 // Legend bar
 svgContent += '<rect x="4" y="194" width="492" height="16" rx="3" fill="#0f172a" opacity="0.8"/>';
 svgContent += '<text x="10" y="205" fill="#64748b" font-size="7" font-family="system-ui" font-weight="600">NETWORK TOPOLOGY</text>';
 var legend = [
 {x: 110, color: '#22c55e', label: 'Online'},
 {x: 155, color: '#eab308', label: 'Suspicious'},
 {x: 215, color: '#ef4444', label: 'Threat'},
 {x: 265, color: '#f97316', label: 'Quarantine'},
 {x: 330, color: '#ef4444', label: 'Blocked'},
 {x: 385, color: '#6366f1', label: 'Flow'},
 {x: 430, color: '#818cf8', label: 'GW=Gateway'}
];
 legend.forEach(function(l) {
 svgContent += '<circle cx="' + (l.x - 6) + '" cy="201" r="3" fill="' + l.color + '"/>';
 svgContent += '<text x="' + l.x + '" y="204" fill="#64748b" font-size="6.5" font-family="system-ui">' + l.label + '</text>';
 });
 svg.innerHTML = svgContent;
 }

 // Polling is started dynamically in startWatchdog() now

 /* Model Performance Monitoring */

 const MM_INTERVAL = 5000;
 let mmChart = null;
 const mmColors = {
 accuracy: '#6366f1',
 precision: '#22c55e',
 recall: '#f59e0b',
 f1: '#ef4444',
 drift: '#a855f7',
 };

 function fetchModelMetrics() {
 fetch('/api/model-monitor/summary', { credentials: 'include' })
.then(function(r) { return r.json(); })
.then(function(d) {
 if (d.error) return;
 setText('mm-accuracy', (d.ensemble_accuracy * 100).toFixed(1) + '%');
 setText('mm-precision', (d.ensemble_precision * 100).toFixed(1) + '%');
 setText('mm-recall', (d.ensemble_recall * 100).toFixed(1) + '%');
 setText('mm-f1', (d.ensemble_f1 * 100).toFixed(1) + '%');
 setText('mm-predictions', d.total_predictions);
 var driftEl = document.getElementById('mm-drift');
 if (driftEl) {
 driftEl.textContent = d.ensemble_drift_status;
 driftEl.style.color = d.ensemble_drift_status === 'critical' ? '#ef4444' :
 d.ensemble_drift_status === 'warning' ? '#f59e0b' : '#22c55e';
 }
 })
.catch(function() {});
 }

 function fetchModelTable() {
 fetch('/api/model-monitor/metrics', { credentials: 'include' })
.then(function(r) { return r.json(); })
.then(function(metrics) {
 if (metrics.error) return;
 var tbody = document.getElementById('mm-model-table');
 if (!tbody) return;
 var html = '';
 var names = {
 isolation_forest: 'Isolation Forest', autoencoder: 'Autoencoder',
 nlp_classifier: 'NLP Classifier', behavior_profiler: 'Behavior Profiler',
 ip_reputation: 'IP Reputation', historical_risk: 'Historical Risk', ensemble: 'Ensemble'
 };
 Object.keys(metrics).forEach(function(k) {
 var m = metrics[k];
 var driftColor = m.drift_status === 'critical' ? '#ef4444' : m.drift_status === 'warning' ? '#f59e0b' : '#22c55e';
 html += '<tr style="border-bottom:1px solid var(--border)">';
 html += '<td style="padding:0.4rem;font-weight:600">' + (names[k] || k) + '</td>';
 html += '<td style="text-align:center;padding:0.4rem">' + (m.accuracy * 100).toFixed(1) + '%</td>';
 html += '<td style="text-align:center;padding:0.4rem">' + (m.precision * 100).toFixed(1) + '%</td>';
 html += '<td style="text-align:center;padding:0.4rem">' + (m.recall * 100).toFixed(1) + '%</td>';
 html += '<td style="text-align:center;padding:0.4rem;font-weight:600">' + (m.f1_score * 100).toFixed(1) + '%</td>';
 html += '<td style="text-align:center;padding:0.4rem"><span style="color:' + driftColor + ';font-weight:600">' + m.drift_status + '</span></td>';
 html += '</tr>';
 });
 tbody.innerHTML = html;
 })
.catch(function() {});
 }

 function fetchConfusionMatrix() {
 fetch('/api/model-monitor/confusion/ensemble', { credentials: 'include' })
.then(function(r) { return r.json(); })
.then(function(cm) {
 if (cm.error) return;
 setText('mm-tn', cm.true_negatives);
 setText('mm-fp', cm.false_positives);
 setText('mm-fn', cm.false_negatives);
 setText('mm-tp', cm.true_positives);
 })
.catch(function() {});
 }

 function drawMMChart(seriesData) {
 var canvas = document.getElementById('mm-chart');
 if (!canvas || !canvas.getContext) return;
 var ctx = canvas.getContext('2d');
 var W = canvas.width = canvas.offsetWidth * (window.devicePixelRatio || 1);
 var H = canvas.height = 180 * (window.devicePixelRatio || 1);
 ctx.scale(window.devicePixelRatio || 1, window.devicePixelRatio || 1);
 var w = canvas.offsetWidth, h = 180;
 ctx.clearRect(0, 0, w, h);

 var metrics = ['accuracy', 'precision', 'recall', 'f1'];
 var allVals = [];
 metrics.forEach(function(mk) {
 var s = seriesData[mk] || [];
 s.forEach(function(p) { allVals.push(p.v); });
 });
 if (allVals.length === 0) {
 ctx.fillStyle = '#64748b';
 ctx.font = '12px system-ui';
 ctx.textAlign = 'center';
 ctx.fillText('No data yet - run triage and submit feedback to populate charts', w / 2, h / 2);
 return;
 }

 var pad = { l: 40, r: 10, t: 10, b: 25 };
 var chartW = w - pad.l - pad.r;
 var chartH = h - pad.t - pad.b;

 // Y axis
 ctx.strokeStyle = 'rgba(100,116,139,0.3)';
 ctx.lineWidth = 0.5;
 for (var yv = 0; yv <= 1; yv += 0.2) {
 var yy = pad.t + chartH * (1 - yv);
 ctx.beginPath(); ctx.moveTo(pad.l, yy); ctx.lineTo(pad.l + chartW, yy); ctx.stroke();
 ctx.fillStyle = '#64748b'; ctx.font = '9px system-ui'; ctx.textAlign = 'right';
 ctx.fillText((yv * 100).toFixed(0) + '%', pad.l - 4, yy + 3);
 }

 // Draw lines
 metrics.forEach(function(mk) {
 var s = seriesData[mk] || [];
 if (s.length < 2) return;
 ctx.strokeStyle = mmColors[mk];
 ctx.lineWidth = 2;
 ctx.beginPath();
 s.forEach(function(p, i) {
 var x = pad.l + (i / Math.max(s.length - 1, 1)) * chartW;
 var y = pad.t + chartH * (1 - p.v);
 if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
 });
 ctx.stroke();

 // Dots
 s.forEach(function(p, i) {
 var x = pad.l + (i / Math.max(s.length - 1, 1)) * chartW;
 var y = pad.t + chartH * (1 - p.v);
 ctx.fillStyle = mmColors[mk];
 ctx.beginPath(); ctx.arc(x, y, 3, 0, Math.PI * 2); ctx.fill();
 });
 });

 // Legend
 var lx = pad.l;
 metrics.forEach(function(mk) {
 ctx.fillStyle = mmColors[mk];
 ctx.beginPath(); ctx.arc(lx + 5, h - 6, 4, 0, Math.PI * 2); ctx.fill();
 ctx.fillStyle = '#94a3b8'; ctx.font = '9px system-ui'; ctx.textAlign = 'left';
 ctx.fillText(mk.charAt(0).toUpperCase() + mk.slice(1), lx + 12, h - 3);
 lx += ctx.measureText(mk).width + 24;
 });
 }

 function fetchMMChart() {
 var sel = document.getElementById('mm-model-select');
 var model = sel ? sel.value : 'ensemble';
 fetch('/api/model-monitor/all-timeseries/' + model, { credentials: 'include' })
.then(function(r) { return r.json(); })
.then(function(d) {
 if (d.series) drawMMChart(d.series);
 })
.catch(function() {});
 }

 // Model select change
 var mmSel = document.getElementById('mm-model-select');
 if (mmSel) {
 mmSel.addEventListener('change', fetchMMChart);
 }

 // Initial load + polling
 fetchModelMetrics();
 fetchModelTable();
 fetchConfusionMatrix();
 fetchMMChart();
 setInterval(function() {
 fetchModelMetrics();
 fetchModelTable();
 fetchConfusionMatrix();
 fetchMMChart(); }, MM_INTERVAL);

})();

// Automated Response & Compliance polling
(function() {
 var AR_INTERVAL = 10000;
 function pollAR() {
 try { loadAutomatedResponse(); } catch(e) {}
 try { loadCompliance(); } catch(e) {}
 }
 pollAR();
 setInterval(pollAR, AR_INTERVAL);
})();

// SOC Report Functions 
