
function openReportModal() {
 var m = document.getElementById('report-modal');
 if (m) { m.style.display = 'flex'; }
}
function closeReportModal() {
 var m = document.getElementById('report-modal');
 if (m) { m.style.display = 'none'; }
}
function closeReportResult() {
 var m = document.getElementById('report-result-modal');
 if (m) { m.style.display = 'none'; }
}

function generateSOCReport(type) {
 closeReportModal();
 var contentEl = document.getElementById('report-result-content');
 if (contentEl) contentEl.innerHTML = '<div style="text-align:center;padding:3rem"><div style="font-size:2rem;animation:spin 1s linear infinite;display:inline-block">&#9881;</div><p style="color:#94a3b8;margin-top:1rem">Generating ' + type + ' report...</p></div>';
 var m = document.getElementById('report-result-modal');
 if (m) { m.style.display = 'block'; }

 // Fetch JSON report data
 authFetch('/api/soc-reports/generate?report_type=' + type)
.then(function(r) { return r.ok ? r.json() : Promise.reject(r); })
.then(function(data) {
 renderReportResult(data, contentEl);
 })
.catch(function(err) {
 if (contentEl) contentEl.innerHTML = '<div style="text-align:center;padding:2rem;color:#ef4444">Failed to generate report. Please try again.</div>';
 });
}

function renderReportResult(data, el) {
 if (!el) return;
 var s = data.sections || {};
 var ss = s.system_status || {};
 var to = s.traffic_overview || {};
 var at = s.alerts_threats || {};
 var fa = s.file_analysis || {};
 var ai = s.ai_performance || {};
 var act = s.actions_taken || {};

 function statBlock(val, label, color) {
 return '<div style="text-align:center;background:#1e293b;border-radius:8px;padding:0.8rem;border:1px solid #2a2a3e"><div style="font-size:1.5rem;font-weight:700;color:' + (color || '#818cf8') + '">' + val + '</div><div style="font-size:0.65rem;color:#94a3b8;text-transform:uppercase;margin-top:2px">' + label + '</div></div>';
 }

 var html = '';
 html += '<h2 style="color:#818cf8;margin-bottom:0.5rem">&#128202; SOC Status Report</h2>';
 html += '<p style="color:#64748b;font-size:0.8rem;margin-bottom:1.5rem">ID: ' + data.report_id + ' &bull; ' + (data.period_label || '') + ' &bull; ' + (data.generated_at_human || '') + '</p>';

 // System Status
 html += '<h3 style="color:#818cf8;font-size:0.9rem;margin-bottom:0.5rem">&#9881; System Status</h3>';
 html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:0.5rem;margin-bottom:1.5rem">';
 html += statBlock(ss.monitoring_active ? 'ACTIVE' : 'INACTIVE', 'Monitoring', ss.monitoring_active ? '#22c55e' : '#ef4444');
 html += statBlock(ss.devices_connected || 0, 'Devices');
 html += statBlock(ss.devices_online || 0, 'Online');
 html += statBlock(ss.network_interface || 'auto', 'Interface', '#94a3b8');
 html += '</div>';

 // Traffic
 html += '<h3 style="color:#818cf8;font-size:0.9rem;margin-bottom:0.5rem">&#128200; Traffic Overview</h3>';
 html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:0.5rem;margin-bottom:1.5rem">';
 html += statBlock((to.total_packets || 0).toLocaleString(), 'Packets');
 html += statBlock(to.bandwidth_mbps || 0 + ' Mbps', 'Bandwidth');
 html += statBlock(to.packets_per_second || 0, 'Packets/sec');
 html += statBlock(to.active_flows || 0, 'Active Flows');
 html += '</div>';

 // Alerts
 html += '<h3 style="color:#818cf8;font-size:0.9rem;margin-bottom:0.5rem">&#128680; Alerts & Threats</h3>';
 html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:0.5rem;margin-bottom:1.5rem">';
 html += statBlock((at.total_alerts_received || 0).toLocaleString(), 'Total Received');
 html += statBlock((at.alerts_suppressed || 0).toLocaleString(), 'Suppressed', '#22c55e');
 html += statBlock((at.alerts_kept || 0).toLocaleString(), 'Actionable');
 html += statBlock(at.suppression_rate || '0%', 'Suppression Rate', '#eab308');
 html += '</div>';

 // File Analysis
 html += '<h3 style="color:#818cf8;font-size:0.9rem;margin-bottom:0.5rem">&#128194; File Analysis</h3>';
 html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:0.5rem;margin-bottom:1.5rem">';
 html += statBlock(fa.files_scanned || 0, 'Scanned');
 html += statBlock(fa.malicious_detected || 0, 'Malicious', '#ef4444');
 html += statBlock(fa.suspicious_detected || 0, 'Suspicious', '#f97316');
 html += statBlock(fa.clean_files || 0, 'Clean', '#22c55e');
 html += '</div>';

 // AI Performance
 html += '<h3 style="color:#818cf8;font-size:0.9rem;margin-bottom:0.5rem">&#129302; AI Performance</h3>';
 html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:0.5rem;margin-bottom:1.5rem">';
 html += statBlock((ai.trust_score || 0) + '/100', 'Trust Score');
 html += statBlock(Math.round((ai.agreement_rate || 0) * 100) + '%', 'Agreement');
 html += statBlock(ai.feedback_signals || 0, 'Feedback Signals');
 var models = ai.models || {};
 var trained = Object.keys(models).filter(function(k) { return models[k].trained; }).length;
 html += statBlock(trained + '/' + Object.keys(models).length, 'Models Active', '#22c55e');
 html += '</div>';

 // Actions
 html += '<h3 style="color:#818cf8;font-size:0.9rem;margin-bottom:0.5rem">&#9889; Actions Taken</h3>';
 html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:0.5rem;margin-bottom:1.5rem">';
 html += statBlock(act.ips_blocked || 0, 'IPs Blocked', '#ef4444');
 html += statBlock(act.devices_quarantined || 0, 'Quarantined', '#f97316');
 html += statBlock(act.firewall_rules_applied || 0, 'Firewall Rules');
 html += '</div>';

 // Recommendations
 var recs = data.recommendations || [];
 if (recs.length) {
 html += '<h3 style="color:#818cf8;font-size:0.9rem;margin-bottom:0.5rem">&#128161; Recommendations</h3>';
 html += '<div style="background:#1e293b;border-radius:8px;padding:1rem;margin-bottom:1rem">';
 recs.forEach(function(r) { html += '<div style="padding:3px 0;color:#fbbf24;font-size:0.85rem">&#8226; ' + r + '</div>'; });
 html += '</div>';
 }

 // Actions
 html += '<div style="display:flex;gap:0.5rem;margin-top:1rem">';
 html += '<a href="/api/soc-reports/html?report_type=' + (data.report_type || 'on_demand') + '" target="_blank" style="background:#6366f1;color:#fff;padding:8px 16px;border-radius:6px;text-decoration:none;font-size:0.85rem">Open HTML Report</a>';
 html += '<a href="/api/soc-reports/pdf/quick?report_type=' + (data.report_type || 'on_demand') + '" target="_blank" style="background:#ef4444;color:#fff;padding:8px 16px;border-radius:6px;text-decoration:none;font-size:0.85rem">Download PDF</a>';
 html += '<button onclick="closeReportResult()" style="background:#333;color:#e2e8f0;border:1px solid #555;padding:8px 16px;border-radius:6px;cursor:pointer;font-size:0.85rem">Close</button>';
 html += '</div>';

 el.innerHTML = html;
}

// 
// COMMAND PALETTE (Ctrl+K)
// 

var _cmdPaletteCommands = [];
var _cmdPaletteSelected = 0;

function openCommandPalette() {
 var panel = document.getElementById('command-palette');
 panel.style.display = 'block';
 var input = document.getElementById('cmd-palette-input');
 input.value = '';
 input.focus();
 _cmdPaletteSelected = 0;
 // Load commands if not cached
 if (_cmdPaletteCommands.length === 0) {
 fetch('/api/system/commands', {headers: authHeaders()}).then(function(r) { return r.json(); }).then(function(d) {
 _cmdPaletteCommands = d.commands || [];
 renderCommandPalette('');
 });
 } else {
 renderCommandPalette('');
 }
}

function closeCommandPalette() {
 document.getElementById('command-palette').style.display = 'none';
}

function filterCommands(query) {
 _cmdPaletteSelected = 0;
 renderCommandPalette(query.toLowerCase());
}

function renderCommandPalette(query) {
 var el = document.getElementById('cmd-palette-results');
 var filtered = _cmdPaletteCommands;
 if (query) {
 filtered = _cmdPaletteCommands.filter(function(c) {
 return c.label.toLowerCase().includes(query) || c.category.toLowerCase().includes(query);
 });
 }
 // Group by category
 var groups = {};
 filtered.forEach(function(c) {
 if (!groups[c.category]) groups[c.category] = [];
 groups[c.category].push(c);
 });
 var html = '';
 var idx = 0;
 Object.keys(groups).forEach(function(cat) {
 html += '<div style="padding:6px 16px;font-size:0.7rem;color:#64748b;text-transform:uppercase;letter-spacing:0.05em">' + cat + '</div>';
 groups[cat].forEach(function(cmd) {
 var selected = idx === _cmdPaletteSelected;
 html += '<div class="cmd-item" data-idx="' + idx + '" onclick="executeCommand(\'' + cmd.id + '\')" style="padding:8px 16px;cursor:pointer;display:flex;justify-content:space-between;align-items:center;border-radius:6px;margin:0 8px;' + (selected ? 'background:#2a2a4e;color:#fff' : 'color:#e2e8f0') + '" onmouseenter="_cmdPaletteSelected=' + idx + ';renderCommandPalette(\'\')" >';
 html += '<span style="font-size:0.9rem">' + cmd.label + '</span>';
 if (cmd.shortcut) {
 html += '<kbd style="background:#333;color:#94a3b8;padding:2px 8px;border-radius:4px;font-size:0.7rem;margin-left:12px">' + cmd.shortcut + '</kbd>';
 }
 html += '</div>';
 idx++;
 });
 });
 if (filtered.length === 0) {
 html = '<div style="padding:24px;text-align:center;color:#64748b">No commands found</div>';
 }
 el.innerHTML = html;
}

function executeCommand(cmdId) {
 closeCommandPalette();
 var cmd = _cmdPaletteCommands.find(function(c) { return c.id === cmdId; });
 if (!cmd) return;
 switch(cmd.action) {
 case 'scrollTo':
 var el = document.querySelector('[id="' + cmd.target + '"]') || document.querySelector('main');
 if (el) el.scrollIntoView({behavior: 'smooth'});
 break;
 case 'loadDemo': loadDemoAlerts(); break;
 case 'load10k': load10kAlerts(); break;
 case 'startDemoCapture': startDemoCapture(); break;
 case 'stopCapture': stopCapture(); break;
 case 'generateReport': openReportModal(); break;
 case 'exportPDF': window.open('/api/soc-reports/pdf/quick?report_type=on_demand', '_blank'); break;
 case 'trainModels': trainModels(); break;
 case 'refresh': location.reload(); break;
 case 'toggleTheme': toggleTheme(); break;
 case 'toggleNotifications': toggleNotifications(); break;
 case 'toggleFullscreen': toggleFullscreen(); break;
 case 'openURL': window.open(cmd.target, '_blank'); break;
 case 'showShortcuts': showShortcuts(); break;
 case 'blockIP': promptBlockIP(); break;
 case 'isolateDevice': promptIsolateDevice(); break;
 case 'quarantineDevice': promptQuarantineDevice(); break;
 case 'requestElevation': requestElevation(); break;
 case 'manageUsers': window.open('/api/users', '_blank'); break;
 case 'viewAudit': window.open('/api/audit', '_blank'); break;
 case 'systemConfig': window.open('/api/system/info', '_blank'); break;
 }
}

// Keyboard navigation for command palette
document.addEventListener('keydown', function(e) {
 // Ctrl+K: Open command palette
 if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
 e.preventDefault();
 var panel = document.getElementById('command-palette');
 if (panel.style.display === 'none' || !panel.style.display) {
 openCommandPalette();
 } else {
 closeCommandPalette();
 }
 return;
 }
 // Escape: Close panels
 if (e.key === 'Escape') {
 closeCommandPalette();
 document.getElementById('notification-panel').style.display = 'none';
 document.getElementById('system-metrics-panel').style.display = 'none';
 document.getElementById('shortcuts-modal').style.display = 'none';
 return;
 }
 // Arrow keys in command palette
 var palette = document.getElementById('command-palette');
 if (palette.style.display === 'block') {
 if (e.key === 'ArrowDown') {
 e.preventDefault();
 _cmdPaletteSelected = Math.min(_cmdPaletteSelected + 1, _cmdPaletteCommands.length - 1);
 renderCommandPalette(document.getElementById('cmd-palette-input').value.toLowerCase());
 } else if (e.key === 'ArrowUp') {
 e.preventDefault();
 _cmdPaletteSelected = Math.max(_cmdPaletteSelected - 1, 0);
 renderCommandPalette(document.getElementById('cmd-palette-input').value.toLowerCase());
 } else if (e.key === 'Enter') {
 e.preventDefault();
 if (_cmdPaletteCommands[_cmdPaletteSelected]) {
 executeCommand(_cmdPaletteCommands[_cmdPaletteSelected].id);
 }
 }
 return;
 }
 // Ctrl+T: Toggle theme
 if ((e.ctrlKey || e.metaKey) && e.key === 't') {
 e.preventDefault();
 toggleTheme();
 return;
 }
 // Ctrl+N: Toggle notifications
 if ((e.ctrlKey || e.metaKey) && e.key === 'n') {
 e.preventDefault();
 toggleNotifications();
 return;
 }
 // Ctrl+M: Toggle system metrics
 if ((e.ctrlKey || e.metaKey) && e.key === 'm') {
 e.preventDefault();
 toggleSystemMetrics();
 return;
 }
 // ?: Show shortcuts
 if (e.key === '?' && !e.target.matches('input,textarea')) {
 showShortcuts();
 }
 // /: Focus search
 if (e.key === '/' && !e.target.matches('input,textarea')) {
 e.preventDefault();
 var searchInput = document.querySelector('input[placeholder*="Search"]');
 if (searchInput) searchInput.focus();
 }
});


// 
// NOTIFICATION CENTER
// 

var _notifPanelOpen = false;

function toggleNotifications() {
 _notifPanelOpen = !_notifPanelOpen;
 var panel = document.getElementById('notification-panel');
 panel.style.display = _notifPanelOpen ? 'block' : 'none';
 if (_notifPanelOpen) loadNotifications();
}

function loadNotifications() {
 fetch('/api/notifications?limit=50', {headers: authHeaders()}).then(function(r) { return r.json(); }).then(function(d) {
 var el = document.getElementById('notification-list');
 var unread = document.getElementById('notif-unread-badge');
 var bellBadge = document.getElementById('notif-bell-badge');
 if (d.unread > 0) {
 unread.style.display = 'inline';
 unread.textContent = d.unread;
 bellBadge.style.display = 'flex';
 bellBadge.textContent = d.unread > 9 ? '9+' : d.unread;
 } else {
 unread.style.display = 'none';
 bellBadge.style.display = 'none';
 }
 var notifs = d.notifications || [];
 if (notifs.length === 0) {
 el.innerHTML = '<div style="padding:40px;text-align:center;color:#64748b"><div style="font-size:2rem;margin-bottom:8px">&#128276;</div><p>No notifications yet</p><p style="font-size:0.8rem;margin-top:4px">Alerts and events will appear here</p></div>';
 return;
 }
 var html = '';
 notifs.forEach(function(n) {
 var colors = {info: '#818cf8', warning: '#f59e0b', critical: '#ef4444', success: '#22c55e'};
 var color = colors[n.level] || '#818cf8';
 var icons = {system: '&#9881;', alert: '&#128680;', capture: '&#128225;', ai: '&#129302;', user: '&#128100;'};
 var icon = icons[n.category] || '&#128172;';
 html += '<div onclick="markNotificationRead(\'' + n.id + '\')" style="padding:12px 16px;border-bottom:1px solid #222;cursor:pointer;' + (n.read ? 'opacity:0.6' : 'background:#1a1a2e') + '"><div style="display:flex;gap:10px;align-items:flex-start"><div style="color:' + color + ';font-size:1.1rem;margin-top:2px">' + icon + '</div><div style="flex:1"><div style="display:flex;justify-content:space-between;align-items:center"><b style="color:#e2e8f0;font-size:0.85rem">' + n.title + '</b><span style="color:#64748b;font-size:0.7rem">' + n.timestamp_human + '</span></div><p style="color:#94a3b8;font-size:0.8rem;margin:4px 0 0 0;line-height:1.4">' + n.message + '</p></div>' + (n.read ? '' : '<div style="width:8px;height:8px;border-radius:50%;background:' + color + ';flex-shrink:0;margin-top:6px"></div>') + '</div></div>';
 });
 el.innerHTML = html;
 });
}

function markNotificationRead(notifId) {
 fetch('/api/notifications/read', {method: 'POST', headers: Object.assign({'Content-Type': 'application/json'}, authHeaders()), body: JSON.stringify({notification_id: notifId})}).then(function() {
 loadNotifications();
 });
}

function markAllNotificationsRead() {
 fetch('/api/notifications/read', {method: 'POST', headers: Object.assign({'Content-Type': 'application/json'}, authHeaders()), body: JSON.stringify({})}).then(function() {
 loadNotifications();
 });
}

// Auto-refresh notifications every 30 seconds
setInterval(function() {
 if (_notifPanelOpen) loadNotifications();
}, 30000);


// 
// DARK/LIGHT THEME TOGGLE
// 

var _currentTheme = localStorage.getItem('soc-theme') || 'dark';

function toggleTheme() {
 _currentTheme = _currentTheme === 'dark' ? 'light' : 'dark';
 applyTheme(_currentTheme);
 localStorage.setItem('soc-theme', _currentTheme);
 fetch('/api/system/theme', {method: 'POST', headers: Object.assign({'Content-Type': 'application/json'}, authHeaders()), body: JSON.stringify({theme: _currentTheme})});
}

function applyTheme(theme) {
 var btn = document.getElementById('theme-toggle-btn');
 if (!btn) return; // element not in DOM yet
 if (theme === 'light') {
 document.body.style.background = '#f0f2f5';
 document.body.style.color = '#1a1a2e';
 btn.innerHTML = '&#9728;';
 // Update key elements
 document.querySelectorAll('[style*="background:#0f0f1a"], [style*="background:#1a1a2e"], [style*="background:#1e293b"]').forEach(function(el) {
 el.style.background = '#ffffff';
 el.style.borderColor = '#e0e0e0';
 });
 document.querySelectorAll('[style*="color:#e2e8f0"], [style*="color:#f8fafc"]').forEach(function(el) {
 el.style.color = '#1a1a2e';
 });
 document.querySelectorAll('[style*="color:#94a3b8"], [style*="color:#64748b"]').forEach(function(el) {
 el.style.color = '#64748b';
 });
 } else {
 document.body.style.background = '#0a0a1a';
 document.body.style.color = '#e2e8f0';
 btn.innerHTML = '&#9790;';
 location.reload(); // Simple way to reset all styles
 }
}

// Apply saved theme on load
applyTheme(_currentTheme);


// 
// SYSTEM METRICS PANEL
// 

var _metricsPanelOpen = false;
var _metricsInterval = null;

function toggleSystemMetrics() {
 _metricsPanelOpen = !_metricsPanelOpen;
 var panel = document.getElementById('system-metrics-panel');
 panel.style.display = _metricsPanelOpen ? 'block' : 'none';
 if (_metricsPanelOpen) {
 loadSystemMetrics();
 _metricsInterval = setInterval(loadSystemMetrics, 3000);
 } else if (_metricsInterval) {
 clearInterval(_metricsInterval);
 _metricsInterval = null;
 }
}

function loadSystemMetrics() {
 fetch('/api/system/metrics', {headers: authHeaders()}).then(function(r) { return r.json(); }).then(function(d) {
 if (d.error) return;
 var el = document.getElementById('system-metrics-content');
 var cpu = d.cpu || {};
 var mem = d.memory || {};
 var disk = d.disk || {};
 var sys = d.system || {};
 var net = d.network || {};
 var html = '';
 // CPU
 var cpuColor = cpu.percent > 80 ? '#ef4444' : cpu.percent > 60 ? '#f59e0b' : '#22c55e';
 html += '<div style="text-align:center"><div style="position:relative;width:80px;height:80px;margin:0 auto"><svg viewBox="0 0 36 36" style="width:80px;height:80px"><circle cx="18" cy="18" r="15.5" fill="none" stroke="#333" stroke-width="3"/><circle cx="18" cy="18" r="15.5" fill="none" stroke="' + cpuColor + '" stroke-width="3" stroke-dasharray="' + (cpu.percent * 0.974) + ' 100" stroke-linecap="round" transform="rotate(-90 18 18)"/></svg><div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);font-size:1.1rem;font-weight:700;color:' + cpuColor + '">' + Math.round(cpu.percent) + '%</div></div><div style="color:#94a3b8;font-size:0.75rem;margin-top:4px">CPU</div><div style="color:#64748b;font-size:0.65rem">' + (cpu.count || '?') + ' cores</div></div>';
 // Memory
 var memColor = mem.percent > 80 ? '#ef4444' : mem.percent > 60 ? '#f59e0b' : '#818cf8';
 html += '<div style="text-align:center"><div style="position:relative;width:80px;height:80px;margin:0 auto"><svg viewBox="0 0 36 36" style="width:80px;height:80px"><circle cx="18" cy="18" r="15.5" fill="none" stroke="#333" stroke-width="3"/><circle cx="18" cy="18" r="15.5" fill="none" stroke="' + memColor + '" stroke-width="3" stroke-dasharray="' + (mem.percent * 0.974) + ' 100" stroke-linecap="round" transform="rotate(-90 18 18)"/></svg><div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);font-size:1.1rem;font-weight:700;color:' + memColor + '">' + Math.round(mem.percent) + '%</div></div><div style="color:#94a3b8;font-size:0.75rem;margin-top:4px">Memory</div><div style="color:#64748b;font-size:0.65rem">' + Math.round(mem.used_mb/1024) + '/' + Math.round(mem.total_mb/1024) + ' GB</div></div>';
 // Disk
 var diskColor = disk.percent > 80 ? '#ef4444' : disk.percent > 60 ? '#f59e0b' : '#22c55e';
 html += '<div style="text-align:center"><div style="position:relative;width:80px;height:80px;margin:0 auto"><svg viewBox="0 0 36 36" style="width:80px;height:80px"><circle cx="18" cy="18" r="15.5" fill="none" stroke="#333" stroke-width="3"/><circle cx="18" cy="18" r="15.5" fill="none" stroke="' + diskColor + '" stroke-width="3" stroke-dasharray="' + (disk.percent * 0.974) + ' 100" stroke-linecap="round" transform="rotate(-90 18 18)"/></svg><div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);font-size:1.1rem;font-weight:700;color:' + diskColor + '">' + Math.round(disk.percent) + '%</div></div><div style="color:#94a3b8;font-size:0.75rem;margin-top:4px">Disk</div><div style="color:#64748b;font-size:0.65rem">' + disk.free_gb + ' GB free</div></div>';
 // Network
 html += '<div style="text-align:center"><div style="width:80px;height:80px;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:1.8rem;color:#818cf8">&#8693;</div><div style="color:#94a3b8;font-size:0.75rem;margin-top:4px">Network</div><div style="color:#64748b;font-size:0.65rem">' + formatBytes(net.bytes_sent) + ' sent</div><div style="color:#64748b;font-size:0.65rem">' + formatBytes(net.bytes_recv) + ' recv</div></div>';
 // Uptime + Processes
 html += '<div style="text-align:center"><div style="width:80px;height:80px;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:1.8rem;color:#f59e0b">&#9201;</div><div style="color:#94a3b8;font-size:0.75rem;margin-top:4px">Uptime</div><div style="color:#64748b;font-size:0.65rem">' + (sys.uptime_human || '?') + '</div><div style="color:#64748b;font-size:0.65rem">' + (sys.process_count || 0) + ' procs</div></div>';
 el.innerHTML = html;
 });
}

function formatBytes(bytes) {
 if (!bytes) return '0 B';
 var units = ['B', 'KB', 'MB', 'GB', 'TB'];
 var i = 0;
 while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
 return bytes.toFixed(1) + ' ' + units[i];
}


// 
// KEYBOARD SHORTCUTS MODAL
// 

function showShortcuts() {
 var modal = document.getElementById('shortcuts-modal');
 modal.style.display = 'block';
 fetch('/api/system/shortcuts', {headers: authHeaders()}).then(function(r) { return r.json(); }).then(function(d) {
 var el = document.getElementById('shortcuts-content');
 var groups = {};
 (d.shortcuts || []).forEach(function(s) {
 if (!groups[s.category]) groups[s.category] = [];
 groups[s.category].push(s);
 });
 var html = '';
 Object.keys(groups).forEach(function(cat) {
 html += '<h3 style="color:#818cf8;font-size:0.9rem;margin:1rem 0 0.5rem 0;border-bottom:1px solid #333;padding-bottom:4px">' + cat + '</h3>';
 groups[cat].forEach(function(s) {
 html += '<div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid #1a1a2e"><span style="color:#e2e8f0;font-size:0.85rem">' + s.action + '</span><div>';
 s.keys.forEach(function(k, i) {
 if (i > 0) html += '<span style="color:#64748b;margin:0 2px">+</span>';
 html += '<kbd style="background:#333;color:#e2e8f0;padding:2px 8px;border-radius:4px;font-size:0.75rem;border:1px solid #555">' + k + '</kbd>';
 });
 html += '</div></div>';
 });
 });
 el.innerHTML = html;
 });
}


// 
// UTILITY FUNCTIONS
// 

function toggleFullscreen() {
 if (!document.fullscreenElement) {
 document.documentElement.requestFullscreen().catch(function() {});
 } else {
 document.exitFullscreen();
 }
}

function promptBlockIP() {
 var ip = prompt('Enter IP address to block:');
 if (!ip) return;
 var payload = {ip: ip, reason: 'Manual block from command palette'};
 sendOrQueueAction('/api/firewall/block', payload).then(function(r) {
 showToast(r ? 'IP ' + ip + ' blocked' : 'Offline \u2014 block of ' + ip + ' queued for sync', r ? 'success' : 'warn');
 });
}

function promptIsolateDevice() {
 var ip = prompt('Enter IP address to isolate:');
 if (!ip) return;
 var payload = {ip: ip, reason: 'Manual isolation from command palette'};
 sendOrQueueAction('/api/isolate/ip', payload).then(function(r) {
 showToast(r ? 'Device ' + ip + ' isolated' : 'Offline \u2014 isolation of ' + ip + ' queued for sync', r ? 'success' : 'warn');
 });
}

function promptQuarantineDevice() {
 var ip = prompt('Enter IP address to quarantine:');
 if (ip) {
 var payload = {ip: ip, reason: 'Manual quarantine from command palette'};
 sendOrQueueAction('/api/quarantine/ip', payload).then(function(r) {
 showToast(r ? 'Device ' + ip + ' quarantined' : 'Offline \u2014 quarantine of ' + ip + ' queued for sync', r ? 'success' : 'warn');
 });
 }
}

function trainModels() {
 showToast('Training AI models...', 'info');
 fetch('/api/train', {method: 'POST', headers: authHeaders()}).then(function(r) { return r.json(); }).then(function(d) {
 showToast('Models trained successfully', 'success');
 });
}
