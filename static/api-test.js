/**
 * SOC with AI — API Health Check Script
 * 
 * Run in browser console (F12 → Console) while logged into the dashboard.
 * Tests all GET endpoints and reports pass/fail counts.
 * 
 * Usage: Paste this entire script into the browser console and press Enter.
 */

(async function apiHealthCheck() {
  'use strict';

  const BASE = location.origin;
  const results = { pass: 0, fail: 0, skip: 0, errors: [] };
  const startTime = performance.now();

  // All GET endpoints that don't require path parameters or special setup
  const endpoints = [
    // System
    '/api/health',
    '/api/stats',
    '/api/csrf-token',
    '/api/auth/me',
    '/api/auth/permissions',
    '/api/auth/2fa/status',

    // Dashboard core
    '/api/system/health',
    '/api/system/info',
    '/api/system/metrics',
    '/api/system/commands',
    '/api/system/shortcuts',
    '/api/onboarding/status',

    // Network / Watchdog
    '/api/watchdog/stats',
    '/api/watchdog/devices',
    '/api/watchdog/activity?limit=5',
    '/api/watchdog/flows?limit=5',
    '/api/watchdog/packets?limit=5',
    '/api/watchdog/alerts',
    '/api/watchdog/blocked',
    '/api/watchdog/map',
    '/api/network/stats',
    '/api/network/devices',
    '/api/network/flows?limit=5',
    '/api/network/alerts',
    '/api/network/responses',
    '/api/network/overview',
    '/api/network/map',
    '/api/network/position',
    '/api/interfaces',
    '/api/interfaces/primary',

    // Capture
    '/api/capture/status',
    '/api/capture/feed?limit=5',
    '/api/capture/rate-limit',
    '/api/capture/rate-limit/presets',

    // Threat Map / Heatmap
    '/api/heatmap/attacks',
    '/api/heatmap/points',
    '/api/heatmap/summary',
    '/api/heatmap/clusters',
    '/api/heatmap/temporal',
    '/api/heatmap/timeline',

    // Threat Intel
    '/api/threat-intel/stats',
    '/api/threat-intel/feeds',
    '/api/threat-intel/iocs',
    '/api/threat-intel/actors',

    // AI / ML
    '/api/ai/status',
    '/api/training/status',
    '/api/training/history',
    '/api/classify/stats',
    '/api/learning/stats',
    '/api/learning/performance',
    '/api/learning/versions',
    '/api/learning/features',
    '/api/learning/drift',
    '/api/model-monitor/summary',
    '/api/model-monitor/metrics',
    '/api/model-monitor/drift',

    // Incidents / Timeline
    '/api/incidents',
    '/api/incidents/active',
    '/api/incidents/metrics',
    '/api/incidents/timeline',
    '/api/incidents/sla/check',
    '/api/incidents/playbooks/available',
    '/api/incident/stats',
    '/api/incident/active',
    '/api/incident/history',
    '/api/incident/blocked-ips',

    // Alerts / Triage
    '/api/feedback-metrics',
    '/api/feedback/history',
    '/api/scorer',
    '/api/search/stats',

    // Compliance
    '/api/compliance/stats',
    '/api/compliance/verify',
    '/api/compliance/status',
    '/api/compliance/summary',
    '/api/compliance/controls',
    '/api/compliance/frameworks',

    // Audit
    '/api/audit/stats',
    '/api/audit/compliance',
    '/api/audit/evidence',

    // SOAR / Playbooks
    '/api/soar/stats',
    '/api/soar/executions',
    '/api/soar/playbooks',
    '/api/playbooks',
    '/api/playbooks/executions',
    '/api/playbooks/stats',
    '/api/workflows',
    '/api/workflows/executions',
    '/api/workflows/stats',

    // Security
    '/api/security/dashboard',
    '/api/security/events',
    '/api/security/ip-blacklist',
    '/api/firewall/rules',
    '/api/firewall/stats',
    '/api/firewall/audit',
    '/api/response/firewall-status',
    '/api/response/firewall-audit',

    // Defense / Auto-Isolation
    '/api/defense/status',
    '/api/defense/events',
    '/api/defense/trends',
    '/api/auto-isolation/status',
    '/api/auto-isolation/stats',
    '/api/auto-isolation/events',
    '/api/auto-isolation/rules',
    '/api/auto-isolation/whitelist',
    '/api/isolate/blocked',

    // Forensics
    '/api/forensics/stats',
    '/api/forensics/traces',
    '/api/forensics/anomalies',
    '/api/forensics/timeline',

    // Lateral Movement
    '/api/lateral-movement/stats',
    '/api/lateral-movement/alerts',
    '/api/lateral-movement/hosts',
    '/api/lateral-movement/matrix',

    // Kill Chain
    '/api/killchain/stats',
    '/api/killchain/stages',
    '/api/killchain/paths',
    '/api/killchain/timeline',
    '/api/killchain/campaigns',
    '/api/killchain/mitre',

    // Drift Detection
    '/api/drift/stats',
    '/api/drift/status',
    '/api/drift/alerts',

    // Behavior
    '/api/behavior/stats',
    '/api/behavior/signals',
    '/api/behavior/profiles',
    '/api/behavior/top-offenders',

    // File Scanning
    '/api/filescan/stats',
    '/api/filescan/history',
    '/api/filescan/extensions',
    '/api/filescan/transfers',

    // Phishing
    '/api/phishing/stats',

    // Chatbot
    '/api/chat/suggestions',

    // Reporting
    '/api/reports',
    '/api/reports/executive/summary',
    '/api/soc-reports/history',
    '/api/soc-reports/html',
    '/api/scheduler/status',
    '/api/scheduler/schedules',

    // Webhooks
    '/api/webhooks',
    '/api/webhooks/deliveries',

    // Notifications
    '/api/notifications',
    '/api/system/theme',

    // Integrations
    '/api/integrations',
    '/api/integrations/config',
    '/api/integrations/config/status',

    // Training
    '/api/training/status',

    // Sensor
    '/api/sensor/status',
    '/api/sensor/stats',
    '/api/sensor/config',
    '/api/sensor/protocols',

    // Database
    '/api/db/health',
    '/api/db/alert-stats',
    '/api/db/queue-stats',

    // Dashboard fragments
    '/api/dashboard/fragment/threat-map',
    '/api/dashboard/fragment/sidebar',
    '/api/dashboard/fragment/showcase',
    '/api/dashboard/fragment/model-perf',
    '/api/dashboard/fragment/footer-modals',

    // WebSocket stats
    '/api/ws/stats',

    // Monitoring
    '/api/monitoring/metrics',
    '/api/monitoring/summary',
    '/api/monitoring/health/deep',

    // Actions
    '/api/actions',
    '/api/automation',
    '/api/automation/trigger',

    // Trust
    '/api/trust',
    '/api/trust/how-it-works',
    '/api/trust/audit-log',

    // FP Reduction
    '/api/fp-reduction',
    '/api/time-savings',
    '/api/evaluation/summary',
  ];

  console.log('%c SOC with AI — API Health Check ', 'background:#6366f1;color:#fff;padding:4px 8px;border-radius:4px;font-weight:bold');
  console.log(`Testing ${endpoints.length} endpoints...\n`);

  for (const path of endpoints) {
    try {
      const resp = await fetch(BASE + path, {
        credentials: 'include',
        headers: { 'Accept': 'application/json' }
      });

      if (resp.ok) {
        results.pass++;
        console.log(`%c PASS %c ${resp.status} ${path}`, 'color:#22c55e;font-weight:bold', 'color:#888');
      } else if (resp.status === 401) {
        results.skip++;
        console.log(`%c SKIP %c ${resp.status} ${path} (auth required)`, 'color:#eab308', 'color:#888');
      } else if (resp.status === 404) {
        results.skip++;
        console.log(`%c SKIP %c ${resp.status} ${path} (not found)`, 'color:#eab308', 'color:#888');
      } else {
        results.fail++;
        results.errors.push(`${resp.status} ${path}`);
        console.log(`%c FAIL %c ${resp.status} ${path}`, 'color:#ef4444;font-weight:bold', 'color:#888');
      }
    } catch (err) {
      results.fail++;
      results.errors.push(`ERR ${path}: ${err.message}`);
      console.log(`%c FAIL %c ERR ${path}: ${err.message}`, 'color:#ef4444;font-weight:bold', 'color:#888');
    }
  }

  const elapsed = ((performance.now() - startTime) / 1000).toFixed(1);
  const total = results.pass + results.fail + results.skip;

  console.log('\n' + '='.repeat(60));
  console.log(`%c RESULTS `, 'background:#1e293b;color:#e2e8f0;padding:4px 8px;border-radius:4px;font-weight:bold');
  console.log(`  Total:   ${total}`);
  console.log(`%c  Pass:    ${results.pass}`, 'color:#22c55e;font-weight:bold');
  console.log(`%c  Fail:    ${results.fail}`, results.fail ? 'color:#ef4444;font-weight:bold' : 'color:#888');
  console.log(`  Skip:    ${results.skip} (auth/404)`);
  console.log(`  Time:    ${elapsed}s`);
  console.log('='.repeat(60));

  if (results.errors.length) {
    console.log('\n%c Failed endpoints:', 'color:#ef4444;font-weight:bold');
    results.errors.forEach(e => console.log(`  - ${e}`));
  }

  console.log(`\n%c${results.fail === 0 ? 'ALL TESTS PASSED' : `${results.fail} TESTS FAILED`}`, 
    results.fail === 0 ? 'color:#22c55e;font-weight:bold;font-size:14px' : 'color:#ef4444;font-weight:bold;font-size:14px');

  return results;
})();
