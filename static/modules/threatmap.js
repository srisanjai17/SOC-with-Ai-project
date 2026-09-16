/* SOC with AI — Threat Map Module
 * Mercator projection, SVG attack lines, threat dots, intel ticker
 * Self-contained IIFE — no dependencies on other modules except esc() from alerts.js
 */
(function() {
  // Mercator projection: lat/lon -> SVG x/y
  function lonToX(lon) { return (lon + 180) * (1000 / 360); }
  function latToY(lat) {
    const latRad = lat * Math.PI / 180;
    const mercN = Math.log(Math.tan((Math.PI / 4) + (latRad / 2)));
    return 250 - (mercN * 250 / Math.PI);
  }

  // No HTTP polling — all updates come via WebSocket streaming.
  // The backend pushes threat_map_update events every 5s to all WS clients.

  let _lastWSAttacks = [];
  let _lastWSPoints = [];
  let _mapRenderPending = false;

  /** Schedule a debounced re-render (coalesces rapid WS messages) */
  function scheduleMapRender(attacks, points, summary) {
    _lastWSAttacks = attacks;
    _lastWSPoints = points;
    if (_mapRenderPending) return;
    _mapRenderPending = true;
    requestAnimationFrame(function() {
      _mapRenderPending = false;
      updateThreatMapWithData(_lastWSAttacks, _lastWSPoints);
      if (summary) updateMapStats(summary);
      updateAttackerClocks(_lastWSAttacks);
      updateMapLegend(_lastWSAttacks);
    });
  }

  function updateThreatMapWithData(attacks, points) {
    const svg = document.getElementById('attack-lines');
    if (!svg) return;
    svg.innerHTML = '';
    renderAttackLines(svg, attacks);
    renderThreatDots(svg, points);
  }

  function renderAttackLines(svg, attacks) {
    if (!attacks || !attacks.length) return;
    const sevColor = (sev) => ({
      critical: '#ff006e', high: '#ff3333', medium: '#3399ff',
      low: '#00ccaa', info: '#88ff44'
    })[sev] || '#ff3333';
    const sevWidth = (sev) => ({
      critical: 3, high: 2.5, medium: 2, low: 1.5, info: 1
    })[sev] || 2;

    attacks.forEach((atk, i) => {
      if (!atk.src_lat || !atk.src_lon || !atk.dst_lat || !atk.dst_lon) return;
      const x1 = lonToX(atk.src_lon), y1 = latToY(atk.src_lat);
      const x2 = lonToX(atk.dst_lon), y2 = latToY(atk.dst_lat);
      const mx = (x1+x2)/2, my = Math.min(y1,y2) - 30 - Math.random()*20;
      const color = sevColor(atk.severity);
      const width = sevWidth(atk.severity);
      const id = 'atk'+i;
      const dur = 2 + Math.random()*2;
      const delay = Math.random()*3;

      // Glow shadow line
      const glow = document.createElementNS('http://www.w3.org/2000/svg','path');
      glow.setAttribute('d', `M${x1},${y1} Q${mx},${my} ${x2},${y2}`);
      glow.setAttribute('fill','none');
      glow.setAttribute('stroke', color);
      glow.setAttribute('stroke-width', width+4);
      glow.setAttribute('stroke-opacity','0.2');
      glow.setAttribute('filter','url(#attack-glow)');
      svg.appendChild(glow);

      // Main attack line
      const path = document.createElementNS('http://www.w3.org/2000/svg','path');
      path.setAttribute('d', `M${x1},${y1} Q${mx},${my} ${x2},${y2}`);
      path.setAttribute('fill','none');
      path.setAttribute('stroke', color);
      path.setAttribute('stroke-width', width);
      path.setAttribute('stroke-linecap','round');
      path.setAttribute('stroke-dasharray','6 4');
      path.classList.add('attack-line-animated');
      path.style.animationDelay = delay + 's';
      svg.appendChild(path);

      // Animated particle
      const particle = document.createElementNS('http://www.w3.org/2000/svg','circle');
      particle.setAttribute('r','3');
      particle.setAttribute('fill', color);
      particle.setAttribute('filter','url(#attack-glow-bright)');
      const anim1 = document.createElementNS('http://www.w3.org/2000/svg','animateMotion');
      anim1.setAttribute('dur', dur+'s');
      anim1.setAttribute('repeatCount','indefinite');
      anim1.setAttribute('begin', delay+'s');
      anim1.setAttribute('path', `M${x1},${y1} Q${mx},${my} ${x2},${y2}`);
      particle.appendChild(anim1);
      svg.appendChild(particle);

      // Fade in/out animation for particle
      const fadeAnim = document.createElementNS('http://www.w3.org/2000/svg','animate');
      fadeAnim.setAttribute('attributeName','opacity');
      fadeAnim.setAttribute('values','0;1;1;0');
      fadeAnim.setAttribute('keyTimes','0;0.1;0.8;1');
      fadeAnim.setAttribute('dur', dur+'s');
      fadeAnim.setAttribute('repeatCount','indefinite');
      fadeAnim.setAttribute('begin', delay+'s');
      particle.appendChild(fadeAnim);

      // Source pulse
      const srcPulse = document.createElementNS('http://www.w3.org/2000/svg','circle');
      srcPulse.setAttribute('cx', x1);
      srcPulse.setAttribute('cy', y1);
      srcPulse.setAttribute('r','3');
      srcPulse.setAttribute('fill', color);
      srcPulse.setAttribute('opacity','0.6');
      const srcAnim = document.createElementNS('http://www.w3.org/2000/svg','animate');
      srcAnim.setAttribute('attributeName','r');
      srcAnim.setAttribute('values','2;6;2');
      srcAnim.setAttribute('dur','2s');
      srcAnim.setAttribute('repeatCount','indefinite');
      srcAnim.setAttribute('begin', delay+'s');
      srcPulse.appendChild(srcAnim);
      svg.appendChild(srcPulse);

      // Destination pulse
      const dstPulse = document.createElementNS('http://www.w3.org/2000/svg','circle');
      dstPulse.setAttribute('cx', x2);
      dstPulse.setAttribute('cy', y2);
      dstPulse.setAttribute('r','3');
      dstPulse.setAttribute('fill', color);
      dstPulse.setAttribute('opacity','0.6');
      const dstAnim = document.createElementNS('http://www.w3.org/2000/svg','animate');
      dstAnim.setAttribute('attributeName','r');
      dstAnim.setAttribute('values','2;6;2');
      dstAnim.setAttribute('dur','2s');
      dstAnim.setAttribute('repeatCount','indefinite');
      dstAnim.setAttribute('begin', (delay+0.5)+'s');
      dstPulse.appendChild(dstAnim);
      svg.appendChild(dstPulse);
    });
  }

  function showThreatDetail(cc, points) {
    const panel = document.getElementById('threat-detail');
    if (!panel) return;
    const pts = points.filter(p => (p.src_country || p.country) === cc);
    const attacks = (_lastWSAttacks || []).filter(a => (a.src_country || a.country) === cc);
    let html = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem">
      <strong style="color:var(--danger)">${cc}</strong>
      <button onclick="document.getElementById('threat-detail').style.display='none'" style="background:none;border:none;color:var(--text-muted);cursor:pointer;font-size:1rem">&times;</button>
    </div>`;
    html += `<div style="font-size:0.65rem;color:var(--text-muted);margin-bottom:0.3rem">${attacks.length} attacks from this country</div>`;
    attacks.slice(0, 5).forEach(a => {
      const color = a.severity === 'critical' ? 'var(--danger)' : a.severity === 'high' ? 'var(--high)' : 'var(--medium)';
      html += `<div style="padding:2px 4px;border-bottom:1px solid var(--border);font-size:0.6rem">
        <span style="color:${color};font-weight:600">${(a.severity || '').toUpperCase()}</span>
        ${a.src_ip || ''} → ${a.dst_ip || ''}:${a.dst_port || ''}
        <span style="color:var(--text-muted)">${a.protocol || ''}</span>
      </div>`;
    });
    panel.innerHTML = html;
    panel.style.display = 'block';
  }

  function renderThreatDots(svg, points) {
    if (!points || !points.length) return;
    points.forEach(p => {
      const lat = p.src_lat || p.lat;
      const lon = p.src_lon || p.lon;
      if (!lat || !lon) return;
      const cx = lonToX(lon), cy = latToY(lat);
      const cc = p.src_country || p.country || '';
      const color = p.severity === 'critical' ? '#ff006e' : p.severity === 'high' ? '#ff3333' : '#3399ff';
      const r = Math.min(3 + (p.count || 1), 8);

      const circle = document.createElementNS('http://www.w3.org/2000/svg','circle');
      circle.setAttribute('cx', cx);
      circle.setAttribute('cy', cy);
      circle.setAttribute('r', r);
      circle.setAttribute('fill', color);
      circle.setAttribute('opacity','0.7');
      circle.setAttribute('stroke', color);
      circle.setAttribute('stroke-width','1');
      circle.setAttribute('stroke-opacity','0.3');
      circle.style.cursor = 'pointer';
      circle.onclick = function() { showThreatDetail(cc, points); };
      svg.appendChild(circle);

      // Pulse animation
      const pulse = document.createElementNS('http://www.w3.org/2000/svg','circle');
      pulse.setAttribute('cx', cx);
      pulse.setAttribute('cy', cy);
      pulse.setAttribute('r', r);
      pulse.setAttribute('fill','none');
      pulse.setAttribute('stroke', color);
      pulse.setAttribute('stroke-width','1');
      const animR = document.createElementNS('http://www.w3.org/2000/svg','animate');
      animR.setAttribute('attributeName','r');
      animR.setAttribute('values', `${r};${r+6};${r}`);
      animR.setAttribute('dur','3s');
      animR.setAttribute('repeatCount','indefinite');
      pulse.appendChild(animR);
      const animO = document.createElementNS('http://www.w3.org/2000/svg','animate');
      animO.setAttribute('attributeName','opacity');
      animO.setAttribute('values','0.5;0;0.5');
      animO.setAttribute('dur','3s');
      animO.setAttribute('repeatCount','indefinite');
      pulse.appendChild(animO);
      svg.appendChild(pulse);

      // Country label
      if (cc) {
        const text = document.createElementNS('http://www.w3.org/2000/svg','text');
        text.setAttribute('x', cx);
        text.setAttribute('y', cy - r - 3);
        text.setAttribute('text-anchor','middle');
        text.setAttribute('fill','#ccc');
        text.setAttribute('font-size','6');
        text.setAttribute('font-family','system-ui');
        text.textContent = cc;
        svg.appendChild(text);
      }
    });
  }

  function updateMapStats(stats) {
    const el = document.getElementById('map-stats');
    if (el) {
      el.textContent = `${stats.total_attacks || 0} attacks | ${stats.unique_countries || 0} countries | ${stats.avg_severity || '--'} severity`;
    }
  }

  function updateAttackerClocks(attacks) {
    const container = document.getElementById('attacker-clocks');
    if (!container || !attacks || !attacks.length) return;
    const countries = {};
    attacks.forEach(a => {
      const cc = a.src_country || a.country;
      if (cc && !countries[cc]) countries[cc] = a.src_lat || a.lat;
    });
    const entries = Object.entries(countries).slice(0, 6);
    container.innerHTML = entries.map(([cc, lat]) => {
      const offset = Math.round((lat || 0) / 15);
      const now = new Date();
      const utcH = now.getUTCHours();
      const localH = (utcH + offset + 24) % 24;
      const time = `${String(localH).padStart(2,'0')}:${String(now.getUTCMinutes()).padStart(2,'0')}`;
      return `<div style="text-align:center;padding:2px 4px;font-size:0.55rem">
        <div style="color:var(--danger);font-weight:600">${cc}</div>
        <div style="color:var(--text-muted)">${time}</div>
      </div>`;
    }).join('');
  }

  function updateMapLegend(attacks) {
    const el = document.getElementById('map-legend');
    if (!el) return;
    // core.js (the active HTTP poller) owns the live legend with severity
    // sparklines; don't overwrite it when that module is running.
    if (window._socMapLegend) return;
    const sevs = {};
    (attacks || []).forEach(a => { const s = a.severity || 'unknown'; sevs[s] = (sevs[s]||0)+1; });
    const colors = { critical: '#ff006e', high: '#ff3333', medium: '#3399ff', low: '#00ccaa', info: '#88ff44' };
    el.innerHTML = Object.entries(sevs).map(([k,v]) =>
      `<span style="font-size:0.55rem;color:${colors[k]||'#888'}">● ${k}: ${v}</span>`
    ).join(' ');
  }

  function formatIOCTime(ts) {
    if (!ts) return '';
    return new Date(ts).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});
  }

  function renderIOCEntry(ioc) {
    const typeColors = { ip: '#ff3333', domain: '#3399ff', hash: '#00ccaa', url: '#88ff44' };
    const color = typeColors[ioc.type] || '#888';
    return `<div style="padding:2px 4px;border-bottom:1px solid var(--border);font-size:0.6rem">
      <span style="color:${color};font-weight:600">${(ioc.type||'').toUpperCase()}</span>
      <span style="color:var(--text)">${ioc.value || ioc.ioc || ''}</span>
      <span style="color:var(--text-muted);float:right">${formatIOCTime(ioc.timestamp)}</span>
    </div>`;
  }

  async function updateIntelTicker() {
    try {
      const resp = await fetch('/api/threat-intel/ticker');
      const data = await resp.json();
      const container = document.getElementById('intel-ticker');
      if (!container) return;
      const iocs = data.iocs || data.recent || [];
      if (!iocs.length) {
        container.innerHTML = '<div style="color:var(--text-muted);font-size:0.6rem;padding:2px 4px">No recent IOCs</div>';
        return;
      }
      container.innerHTML = iocs.slice(0, 10).map(renderIOCEntry).join('');
    } catch(e) {}
  }

  // Expose for WebSocket handler in realtime.js and fragment-loaded handler
  window._threatMapUpdate = updateThreatMapWithData;
  window._scheduleMapRender = scheduleMapRender;
  window._updateIntelTicker = updateIntelTicker;
  window._updateMapStats = updateMapStats;
  window._updateAttackerClocks = updateAttackerClocks;
  window._updateMapLegend = updateMapLegend;

  // Fragment-loaded: render with cached WS data (no HTTP fetch)
  document.addEventListener('fragment-loaded', function(e) {
    var name = (e.detail && e.detail.name) || e.detail;
    if (name === 'threat-map') {
      if (_lastWSAttacks.length || _lastWSPoints.length) {
        updateThreatMapWithData(_lastWSAttacks, _lastWSPoints);
        updateAttackerClocks(_lastWSAttacks);
        updateMapLegend(_lastWSAttacks);
      }
      updateIntelTicker();
    }
  });
})();
