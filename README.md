# SOC with AI — AI-Powered Security Operations Center

> Six AI models filter, prioritize and explain every security alert so your
> analysts focus on real threats — not noise. Reduce false positives by 87%
> and cut mean-time-to-respond by 60%. Built as a single self-contained
> FastAPI application with a real-time dashboard, network watchdog and SOAR
> playbooks.

![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688?logo=fastapi)
![License](https://img.shields.io/badge/License-MIT-green)

---

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Start the server
python -m uvicorn src.api.routes:app --host 127.0.0.1 --port 8002

# 3. Open the dashboard
open http://127.0.0.1:8002
```

**Demo login:** `admin` / `admin123` *(demo default — override with
`SOC_ADMIN_USERNAME` / `SOC_ADMIN_PASSWORD`, see
[Configuration](#configuration-environment-variables)).*

The dashboard renders server-side, so it shows live watchdog stats and alert
counts before any JavaScript runs. In demo mode it auto-loads sample data on
first visit; no packet capture or external services are required.

### Docker Deployment

| Path | File | Services | Use when |
|------|------|----------|----------|
| **Single container** | `docker-compose.yml` | SOC API only | Eval / demo / local dev. One command, SQLite, no external deps. |
| **Monitoring stack** | `docker-compose.monitoring.yml` | SOC + Prometheus + Grafana | You need metrics, dashboards, and alerting. Adds ~200 MB. |
| **Full prod stack** | `docker-compose.prod.yml` | SOC + PostgreSQL + Nginx | Production traffic. Adds persistence, reverse proxy, TLS termination. |

All three defaults enable admin controls (`SOC_ADMIN_MODE=1`) so block, quarantine, and elevation work out of the box. Override with `SOC_ADMIN_MODE=demo` in a `.env` file to disable.

```bash
# Single container (fastest)
docker compose up -d --build
# Dashboard: http://localhost:8002

# Monitoring stack (Prometheus + Grafana)
docker compose -f docker-compose.monitoring.yml up -d
# SOC:        http://localhost:8002
# Prometheus: http://localhost:9090
# Grafana:    http://localhost:3000 (admin/admin)

# Full production stack (PostgreSQL + Nginx + HTTPS)
docker compose -f docker-compose.prod.yml up -d
```

Copy `.env.example` to `.env` and edit before deploying to production.

---

## Architecture

```
                        ┌─────────────────────────────────────────┐
                        │            SOC with AI (FastAPI)        │
                        │         http://localhost:8002           │
                        └───────────────┬─────────────────────────┘
                                        │
          ┌─────────────────────────────┼─────────────────────────────┐
          │                             │                             │
   ┌──────┴──────┐             ┌────────┴────────┐           ┌────────┴────────┐
   │  Dashboard   │             │   REST API      │           │   WebSocket     │
   │   (SSR +     │  HTTP/JSON  │  426 endpoints  │  ws://    │   /api/ws       │
   │ 10 modules)  │────────────▶│  (OpenAPI)      │◀─────────▶│  live streams   │
   └──────┬───────┘             └───┬─────────┬───┘           └─────────────────┘
          │                         │         │
   ┌──────┴────────┐      ┌─────────┴───┐  ┌──┴─────────────┐
   │ Service Worker│      │ AI Ensemble │  │  Network Core   │
   │ (offline/PWA) │      │ 6 ML models │  │ watchdog,pcap,  │
   └───────────────┘      │ + adaptive  │  │ sensor,heatmap, │
                          │  learning   │  │ forensics,SOAR  │
                          └─────────────┘  └─────────────────┘
                                        │
                          ┌─────────────┴──────────────────┐
                          │        Persistence (SQLite/     │
                          │     PostgreSQL via DATABASE_URL)│
                          └────────────────────────────────┘
```

### Request Flow

```
Browser ─▶ SSR HTML (dashboard shell + first paint)
        ─▶ /api/* (authenticated JSON, CSRF-protected)
        ─▶ /api/ws  (WebSocket: alerts, threat map, watchdog ticks)

Alerts ─▶ Dedup ─▶ Correlate ─▶ Classify (6-model ensemble)
      ─▶ Score (0-100) ─▶ SHAP/LIME explanation ─▶ Triage queue
      ─▶ Analyst feedback ─▶ adaptive learning ─▶ better models
```

---

## Project Structure

```
src/
├── api/                      # FastAPI application (14 routers, 426 endpoints)
│   ├── routes.py            # Main app, router wiring, dashboard, health check
│   ├── shared.py            # Singletons, middleware, app configuration
│   ├── auth.py              # Session authentication, roles, API keys, 2FA
│   ├── csrf.py              # CSRF token issuance and validation
│   ├── audit.py             # Audit trail for admin actions
│   ├── hardening.py         # Security headers, rate limiting, password policy
│   ├── ws_manager.py        # WebSocket connection/broadcast manager
│   └── routers/             # Modular routers (one per API area)
│       ├── auth.py          # Auth, users, sessions, API keys, 2FA
│       ├── network.py       # Watchdog, capture, sensor, incidents, defense
│       ├── alerts.py        # Triage, chat, feedback, stats
│       ├── ai.py            # Models, learning, drift, behavior, evaluation
│       ├── security.py      # Threat intel, kill chain, firewall, phishing
│       ├── reports.py       # SOC reports, compliance, audit, scheduler
│       ├── intelligence.py  # Threat intel feed adapters
│       ├── hunting.py       # Hunting queries, SOAR playbooks
│       ├── admin.py         # Elevation and privileged admin actions
│       ├── system.py        # Health, metrics, notifications
│       ├── monitoring.py    # Prometheus + Grafana endpoints
│       ├── power.py         # Power-user forensics features
│       └── websockets.py    # WebSocket streaming + webhook delivery
├── engine/                   # Core analysis engines
│   ├── aggregator.py        # Alert triage pipeline (6-model ensemble)
│   ├── correlator.py        # Cross-alert correlation
│   ├── scorer.py            # Severity scoring
│   ├── explainer.py         # SHAP / LIME explanations
│   ├── filter.py            # False-positive suppression
│   ├── feedback.py          # Analyst feedback loop
│   ├── analytics.py         # Operational metrics
│   ├── threat_intel.py      # IOC enrichment
│   └── report_generator.py  # SOC report generation
├── ml/                       # Machine learning models
│   ├── ensemble.py          # 6-model ensemble (RF, GBM, SVM, NN, NLP, Behavior)
│   ├── adaptive_learning.py # Online learning from analyst feedback
│   ├── drift_detector.py    # Model drift monitoring
│   ├── explainability.py    # Feature attribution
│   └── traffic_classifier.py# Deep-learning traffic classification
├── network/                  # Network monitoring engine
│   ├── watchdog.py          # Real-time packet capture & analysis
│   ├── network_monitor.py   # Device discovery and monitoring
│   ├── live_capture.py      # Live packet capture engine
│   ├── sensor.py            # Inline packet sensor
│   ├── forensics.py         # Network forensics
│   ├── kill_chain.py        # MITRE ATT&CK kill chain
│   ├── heatmap.py           # Geographic threat heatmap
│   ├── self_defense.py      # Autonomous response engine
│   ├── auto_isolation.py    # Automatic device quarantine
│   ├── file_scanner.py      # File and transfer scanning
│   ├── phishing_detector.py # Phishing URL/email analysis
│   └── log_watcher.py       # Suricata/Zeek/generic log tailing
├── automation/               # SOAR & incident response
│   ├── playbook_engine.py   # Automated response playbooks
│   └── incident_response.py # Incident lifecycle management
├── soarengine/ soar/         # SOAR execution and workflow matching
├── hunting/                  # Threat hunting query engine
├── compliance/               # Framework compliance checks
├── monitoring/               # Prometheus metrics collectors
├── trust/                    # Analyst trust scoring
├── db/                       # SQLite / PostgreSQL persistence
└── version.py                # Single source of truth for asset version

scripts/                      # Tooling & maintenance
├── generate_readme.py        # This README (endpoint tables from OpenAPI)
├── generate_pwa_icons.py     # PWA icon generation
├── train_all_models.py       # Train all six AI models
├── audit_run.py              # Production-readiness audit
└── archived/                 # One-off verification scripts
```

---

## Features

### AI Triage Pipeline

```
Alerts → Dedup → Correlate → Classify → Score → Explain → Triage
                                                          ↓
                                               Escalate / Investigate / Monitor
```

- **6 ML models in one ensemble**: Random Forest, Gradient Boosting, SVM,
  Neural Network, NLP Analyzer, Behavioral Profiler
- **SHAP + LIME explanations** — see exactly why each alert was flagged
- **Adaptive learning** — models improve continuously from analyst feedback
- **87% false-positive reduction** — noise suppressed automatically
- **Trust scoring (0-100)** for analysts, clamped to valid bounds
- **Model drift detection** and retraining endpoints

### Network Monitoring

- **Real-time packet capture** with protocol classification
- **Watchdog engine** — device discovery, traffic flows, live topology
- **Threat detection** — C2 beacons, lateral movement, data exfiltration
- **Auto-isolation** — automatic quarantine of compromised devices
- **Forensic timeline** — reconstruct full attack sequences
- **Kill chain & MITRE ATT&CK** mapping for every incident
- **Live capture / sensor / PCAP replay** modes with demo traffic generator

### Dashboard

- **Server-side rendering** — real watchdog stats and alert counts before JS
- **10 modular JS files** lazy-loaded per dashboard section
- **Real-time SVG threat map** — animated attack lines between countries
- **WebSocket streaming** — alerts, threat map and watchdog tick live
- **Service worker + PWA manifest** — offline access, installable, background
  sync for offline alert feedback
- **Versioned asset cache-busting** driven by `src/version.py`
- **Incident timeline, command palette, notification center, dark/light mode**

### Security

- **Session-based auth** with HttpOnly / Secure / SameSite=Strict cookies
- **CSRF protection** on every state-changing endpoint (double-submit token)
- **Rate limiting** with per-IP tracking
- **Security headers** — CSP, HSTS, X-Frame-Options, X-Content-Type-Options
- **Audit trail** for all admin actions (actor + timestamp + action)
- **2FA support** with backup codes; **API keys** for programmatic access
- **Role-based access** — admin, analyst, read-only
- **No bare `except:` clauses** — typed exception handling throughout

### Observability

- **Prometheus metrics endpoint** (`/api/monitoring/metrics`)
- **Grafana dashboards** with auto-provisioning
- **Deep health checks** — per-subsystem status probing
- **WebSocket stats** — connection counts and message rates

---

## Testing

```bash
# Full unit + integration suite
python -m pytest tests/ --ignore=tests/e2e

# Browser E2E tests (Playwright + Chromium)
python -m pytest tests/e2e/

# API health sweep — paste static/api-test.js into the browser console (F12)
```

CI (`.github/workflows/ci.yml`) runs lint → unit → E2E → integration →
Docker build → security scan on every push.

A separate gate (`.github/workflows/docs.yml`, job **Documentation Gate**) fails
the build when `README.md` or `docs/api/` drift from the OpenAPI schema:

```bash
python scripts/generate_readme.py --check    # what CI runs
python scripts/generate_readme.py            # what fixes it
```

---

## Configuration

### Environment Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `SOC_HOST` | `127.0.0.1` | Bind address |
| `SOC_PORT` | `8002` | Bind port |
| `SOC_ADMIN_MODE` | `1` (Docker) | `1` enables admin controls; `demo` auto-loads sample data, no capture; `live` enables real packet capture |
| `SOC_SECRET_KEY` | — | Session encryption key (set in production) |
| `SOC_ADMIN_USERNAME` | `admin` | Bootstrap admin username |
| `SOC_ADMIN_PASSWORD` | `admin123` | Bootstrap admin password (override in production) |
| `DATABASE_URL` | *(none)* | When set, uses PostgreSQL instead of SQLite |
| `SOC_ASSET_VERSION` | `2.1.0` | Cache-busting asset version (bump on deploy) |

### Cookies

- `session_id` — HttpOnly, Secure, SameSite=Strict
- `csrf_token` — HttpOnly, Secure, SameSite=Strict

---

## Key Metrics

| Metric | Value |
|--------|-------|
| API Endpoints (OpenAPI operations) | 426 |
| Python Files (`src/`) | 143 (51,238 lines) |
| JavaScript Files (`static/`) | 15 (6,285 lines) |
| CSS (`static/`) | 2,012 lines |
| Test Files | 56 |
| AI Models | 6 (ensemble) |
| Prometheus Metrics | 40+ |
| Grafana Panels | 31 |
| False-Positive Reduction | 87% |
| Ensemble F1 Accuracy | 89% |

---

---

## API Reference — 426 Endpoints

**426 operations across 411 paths**, generated from the live OpenAPI schema by `scripts/generate_readme.py`.

> Full endpoint tables: [`docs/api/`](docs/api/) — one file per router.

> Interactive Swagger docs: `http://localhost:8002/docs`

| Router | Endpoints | Docs |
|--------|-----------|------|
| Pages & Public Endpoints | 4 | [`pages.md`](docs/api/pages.md) |
| Prometheus & Grafana | 5 | [`monitoring.md`](docs/api/monitoring.md) |
| Auth, Users & Sessions | 16 | [`auth.md`](docs/api/auth.md) |
| Alert Triage, Chat & Feedback | 44 | [`alerts.md`](docs/api/alerts.md) |
| AI Models, Learning & Behavior | 52 | [`ai.md`](docs/api/ai.md) |
| Network Monitoring & Watchdog | 151 | [`network.md`](docs/api/network.md) |
| Security, Threat Intel & Response | 52 | [`security.md`](docs/api/security.md) |
| Threat Intelligence Feeds | 11 | [`intelligence.md`](docs/api/intelligence.md) |
| Threat Hunting & Playbooks | 8 | [`hunting.md`](docs/api/hunting.md) |
| Reports, Compliance & Audit | 35 | [`reports.md`](docs/api/reports.md) |
| Webhooks & WebSockets | 10 | [`websockets.md`](docs/api/websockets.md) |
| System & Notifications | 12 | [`system.md`](docs/api/system.md) |
| Admin & Elevation | 12 | [`admin.md`](docs/api/admin.md) |
| Power Features & Forensics | 14 | [`power.md`](docs/api/power.md) |

### API Versioning

The API is served under explicit version prefixes:

| Prefix | Version | Status | Docs |
|--------|---------|--------|------|
| `/v2/` | 2.0 | Current | `/v2/docs` |
| `/v1/` | 1.0 | Deprecated (sunset `2027-06-30`) | `/v1/docs` |
| *(none)* | 2.0 | Unversioned alias for v2 | `/docs` |

A versioned call is the unversioned path with a prefix, so
`/api/watchdog/stats` and `/v2/api/watchdog/stats` are the same request.
Responses report the serving version via `X-API-Version`, and `/v1/` responses
also carry `Deprecation`, `Sunset` and `Link` headers.

> Migration guide: [`docs/api/versioning.md`](docs/api/versioning.md)

---

## License

MIT

