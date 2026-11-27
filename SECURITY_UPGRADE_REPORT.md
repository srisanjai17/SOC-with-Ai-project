# SOC with AI — Aegis Security & Power Pack v1.0

**Drop-in upgrade · 2026-09-10 · Status: READY**

This pack hardens your platform and adds new AI detection power **without
touching `src/`** — everything mounts onto your existing app.

---

## 1. What you got

| File | Purpose |
|------|---------|
| `soc_security_enhancer.py` | Defense-in-depth ASGI layer: security headers, rate limiting, login lockout, WAF rules, body caps, HMAC-chained audit log, request tracing |
| `soc_powerup.py` | Power Engine v2: DGA, C2-beacon, password-spray, impossible-travel detectors, honeytokens, composite 0-100 risk scoring (`/api/v2/*`) |
| `server_v2.py` | One-file hardened launcher — drop-in replacement for `server.py` |
| `nginx.hardened.conf` | Fixed + hardened reverse proxy (connection limits, admin allowlist, ready TLS block) |
| `docker-compose.secure.yml` | Non-root, read-only rootfs, `cap_drop: ALL`, no-new-privileges, secrets |
| `launch_production.sh` | Generates secrets, loads env, serves via gunicorn |
| `.env.production.example` | Every env knob, documented |

## 2. Integration (3 steps)

```bash
# 1. copy the pack files into your project root
cp soc_security_enhancer.py soc_powerup.py server_v2.py <project>/
cp nginx.hardened.conf docker-compose.secure.yml launch_production.sh .env.production.example <project>/

# 2. local / dev
python server_v2.py          # replaces `python server.py`

# 3. production
cp .env.production.example .env.production   # fill in passwords/keys
./launch_production.sh
# or containerized:
docker compose -f docker-compose.secure.yml up -d --build
```

## 3. New capabilities

**Security (enhancer):**
- CSP / HSTS / COOP / Permissions-Policy on every response (incl. error paths)
- Token-bucket rate limits: 120 req/min general, 8/min on login
- Failed-login lockout with exponential backoff (15 min → up to 1 h), fail2ban-style
- In-line WAF: SQLi, path traversal, XSS, JNDI (`${jndi:`), cloud-SSRF probes → 403 + audit
- 2 MB body cap; tamper-evident audit chain (HMAC-chained lines; `AuditChain.verify()` detects edits)
- `X-Request-ID` tracing into `logs/access.jsonl`

**AI power (Power Engine v2, `/api/v2`):**
| Endpoint | What it does |
|---|---|
| `POST /api/v2/analyze` | Runs all engines on one event → risk 0-100, verdict (`LOG/MONITOR/INVESTIGATE/BLOCK`), MITRE map, actions |
| `POST /api/v2/events` | Bulk ingestion |
| `GET /api/v2/engines` | Engine stats, findings by engine, top-risky indicators |
| `GET /api/v2/risk/{indicator}` | Per-IP / user / domain risk ledger |
| `POST /api/v2/honeytokens` + `GET /hits` | Decoy credentials/files/URLs — any touch = CRITICAL |

Try it:
```bash
curl -s -X POST localhost:8000/api/v2/analyze \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"src_ip":"203.0.113.9","domain":"xqzv7w2k9f.example.com","severity":"high"}'
```

## 4. Verification checklist

- [ ] `curl -I localhost:8000/` → see CSP, X-Frame-Options, COOP headers
- [ ] 6 bad logins → 7th returns `429` with `Retry-After`
- [ ] `curl "localhost:8000/api/triage?x=1%20OR%201=1"` → `403` + entry in `logs/security_audit.jsonl`
- [ ] `python -c "from soc_security_enhancer import AuditChain; print(AuditChain('logs/security_audit.jsonl','KEY').verify())"`
- [ ] 130 rapid requests from one IP → `429`
- [ ] `POST /api/v2/honeytokens` then reference the decoy in an event → risk pinned at 95+, `BLOCK`

## 5. Important notes (read me)

1. **`src/` was not in the upload**, so this pack is deliberately drop-in.
   If you share `src/`, I can wire the audit chain into your admin actions,
   replace the placeholder session check in `soc_powerup._require_session`
   with your real `require_auth`, and move CSP to per-request nonces.
2. **Rotate the Clerk test keys** in `.env.local` — test publishable/secret
   keys were sitting in the repo. Treat them as exposed.
3. **`nginx.conf` had a real bug**: `/static/` aliased `/app/static/` on the
   nginx container, which doesn't exist there → silent 404s. Fixed by
   proxying to the app container.
4. Rate limiter is in-memory → per-process. For multi-worker/gunicorn
   deployments, put nginx zones (included) in front, or move the limiter
   to Redis.
5. WAF regexes are intentionally conservative; whitelist noisy paths via
   `SecurityConfig.exempt_prefixes` if a legit flow trips a rule.

## 6. Suggested fail2ban companion (on the Docker host)

```ini
# /etc/fail2ban/jail.local
[nginx-soc]
enabled  = true
port     = http,https
filter   = nginx-soc
logpath  = /var/log/nginx/access.log
maxretry = 10
findtime = 600
bantime  = 3600
```
```nginx
# /etc/fail2ban/filter.d/nginx-soc.conf
[Definition]
failregex = ^<HOST> - .*"(GET|POST) /.*" (401|403|429) .*$
ignoreregex =
```
