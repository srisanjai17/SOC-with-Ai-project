# API Versioning & Migration

> How API versions are exposed, and how to move a client from v1 to v2.

The API is served under two explicit version prefixes, plus the original
unversioned surface.

| Prefix | Version | Status | Interactive docs |
|--------|---------|--------|------------------|
| `/v2/` | `2.0` | Current | `/v2/docs` |
| `/v1/` | `1.0` | Deprecated — sunset `2027-06-30` | `/v1/docs` |
| *(none)* | `2.0` | Unversioned alias for v2 | `/docs` |

Versioned surfaces are mounted as separate ASGI apps, so the root OpenAPI
schema (`/openapi.json`) keeps describing the unversioned surface only. Each
prefix publishes its own schema at `/v1/openapi.json` and `/v2/openapi.json`.

## Calling a version

The version is the first path segment. These three calls are the same request:

| Unversioned alias (v2) | Current (v2) | Deprecated (v1) |
|------------------------|--------------|-----------------|
| `GET /api/watchdog/stats` | `GET /v2/api/watchdog/stats` | `GET /v1/api/watchdog/stats` |

Pin a version by prefixing the base URL. Everything after the prefix is
unchanged — the routers are the same objects, so authentication, CSRF, rate
limiting and the audit trail all apply identically on every prefix.

## Response headers

Every API response says which version served it:

| Header | Meaning |
|--------|---------|
| `X-API-Version` | The version that handled this request (`1.0` or `2.0`) |
| `X-API-Supported` | The newest version this server offers (`2.0`) |

`/v1/` responses additionally announce the deprecation, so a client can
discover the migration without reading these docs:

| Header | Value |
|--------|-------|
| `Deprecation` | `true` |
| `Sunset` | `2027-06-30` |
| `Link` | `</v2/>; rel="successor-version"` |

## Migrating a client from v1 to v2

v1 and v2 currently serve the same handlers with the same payloads, so the
migration is a base-URL change. The steps:

1. **Point the base URL at `/v2/`.** Replace a `http://host` base with
   `http://host/v2`, or add the prefix to each call.
2. **Move pre-versioning calls too.** If a client still calls the unversioned
   `/api/...` paths, those work today (they are the v2 contract) but pinning
   `/v2/` protects you from future changes.
3. **Verify with the header.** A correctly migrated call returns
   `X-API-Version: 2.0` and no `Deprecation` header.
4. **Assert on the header in CI.** Treat `Deprecation: true` on a response as
   a build failure so a future sunset cannot surprise you.

Because the paths after the prefix are identical, a prefix rewrite is enough:

| Before (v1) | After (v2) |
|-------------|------------|
| `POST /api/auth/login` | `POST /v2/api/auth/login` |
| `GET /api/alerts` | `GET /v2/api/alerts` |
| `GET /api/watchdog/devices` | `GET /v2/api/watchdog/devices` |
| `GET /api/heatmap/attacks` | `GET /v2/api/heatmap/attacks` |
| `GET /api/monitoring/summary` | `GET /v2/api/monitoring/summary` |

## What is not versioned

| Path | Why |
|------|-----|
| `GET /api/health` | Operational liveness probe — monitoring should not have to track API versions |
| `GET /`, `/login` | HTML pages, not API responses |
| `/static/...` | Static assets |

A few non-API routes are reachable under a version prefix as well, because the
versioned surfaces share the application's routers. Prefer the unversioned
paths for HTML and health checks.

## Rate limiting caveat

The rate limiter's exempt-path list is written against the unversioned
`/api/...` paths. A read-only endpoint that is exempt at `/api/...` is counted
against the general request budget when called through `/v1/` or `/v2/`. If you
poll high-frequency endpoints through a version prefix, expect them to consume
that budget.

## Adding a future version

Versions are declared in `src/api/versioning.py`:

- `CURRENT_API_VERSION` / `DEPRECATED_API_VERSION` — the advertised versions.
- `V1_SUNSET_DATE` — the announced end-of-life, echoed in the `Sunset` header.
- `v1_app` / `v2_app` — the mounted sub-apps, built from the router tuple.

To open a v3, build a third sub-app from the same routers (or a trimmed set if
v3 deliberately changes shape), mount it in `src/api/routes.py`, move
`CURRENT_API_VERSION` forward, and add a migration section here.
