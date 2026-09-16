"""Replace the loadTimeline function in dashboard.js with the enhanced version."""
import re

with open("static/dashboard.js", "r", encoding="utf-8") as f:
    content = f.read()

# Find the loadTimeline function
old_start = "    async function loadTimeline() {\r\n"
old_end_marker = "\r\n\r\n    async function loadWebhooks()"

start_idx = content.find(old_start)
if start_idx == -1:
    # Try with \n only
    old_start = "    async function loadTimeline() {\n"
    old_end_marker = "\n\n    async function loadWebhooks()"
    start_idx = content.find(old_start)

if start_idx == -1:
    print("ERROR: Could not find loadTimeline function start")
    exit(1)

end_idx = content.find(old_end_marker, start_idx)
if end_idx == -1:
    print("ERROR: Could not find loadTimeline function end")
    exit(1)

old_func = content[start_idx:end_idx]

new_func = r"""    async function loadTimeline() {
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
          container.innerHTML = '<div class="tl-empty"><div class="icon">&#128737;</div>No active incidents \u2014 alerts above threshold auto-create containment playbooks</div>';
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
              <span class="tl-meta-sep">\u00b7</span>
              <span>${item.completed_steps}/${item.total_steps} steps</span>
              <span class="tl-meta-sep">\u00b7</span>
              <span>${inc.assigned_to || 'Unassigned'}</span>
              ${createdAt ? `<span class="tl-meta-sep">\u00b7</span><span>Created ${createdAt}</span>` : ''}
              ${hasRunning ? `<span class="tl-meta-sep">\u00b7</span><span style="color:var(--high);animation:tl-sla-warning 1s infinite">EXECUTING</span>` : ''}
            </div>
            <div class="tl-progress"><div class="tl-progress-fill ${pClass}" style="width:${pct}%"></div></div>
            <div class="tl-steps">${stepsHtml}</div>
          </div>`;
        }).join('');
      } catch(e) {}
    }"""

content = content[:start_idx] + new_func + content[end_idx:]

with open("static/dashboard.js", "w", encoding="utf-8") as f:
    f.write(content)

print("OK: loadTimeline replaced successfully")
print(f"  Old length: {len(old_func)} chars")
print(f"  New length: {len(new_func)} chars")
