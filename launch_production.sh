#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
# SOC with AI — Production launcher (Aegis pack)
# Generates secrets, applies a safe umask, and serves via gunicorn.
# ═══════════════════════════════════════════════════════════════════
set -euo pipefail
cd "$(dirname "$0")"

SOC_PORT="${SOC_PORT:-8000}"
SOC_WORKERS="${SOC_WORKERS:-4}"
umask 027
mkdir -p logs data secrets

# ── Secrets ────────────────────────────────────────────────────────
if [ ! -f .env.production ]; then
    echo "[AEGIS] generating .env.production ..."
    {
        echo "SOC_SECRET_KEY=$(openssl rand -hex 32)"
        echo "SOC_AUDIT_HMAC=$(openssl rand -hex 32)"
        echo "SOC_ADMIN_PASSWORD=CHANGE-ME-$(openssl rand -hex 8)"
        echo "SOC_HTTPS=1"
        echo "SOC_ADMIN_MODE=1"
        echo "SOC_TRUST_PROXY=1"
        echo "SOC_RATE_PER_MINUTE=120"
        echo "SOC_LOGIN_RATE_PER_MINUTE=8"
        echo "SOC_LOCKOUT_THRESHOLD=5"
        echo "SOC_LOCKOUT_SECONDS=900"
        echo "SOC_MAX_BODY_BYTES=2097152"
        echo "SOC_AUDIT_LOG=logs/security_audit.jsonl"
        echo "SOC_DB_URL=sqlite:///data/soc.db"
    } > .env.production
    chmod 600 .env.production
    echo "[AEGIS] .env.production created — EDIT THE ADMIN PASSWORD before going live"
fi

# ── Load env ───────────────────────────────────────────────────────
set -a
# shellcheck disable=SC1091
. ./.env.production
set +a

if [ "${SOC_ADMIN_PASSWORD:-}" = "" ] || [ "${SOC_ADMIN_PASSWORD#CHANGE-ME}" != "${SOC_ADMIN_PASSWORD}" ]; then
    echo "[AEGIS] WARNING: default admin password detected — set SOC_ADMIN_PASSWORD in .env.production"
fi

echo "[AEGIS] starting SOC with AI on 0.0.0.0:${SOC_PORT} (${SOC_WORKERS} workers)"
exec gunicorn -k uvicorn.workers.UvicornWorker \
    -w "${SOC_WORKERS}" \
    -b "0.0.0.0:${SOC_PORT}" \
    --max-requests 10000 --max-requests-jitter 500 \
    --timeout 60 --graceful-timeout 30 --keep-alive 5 \
    --access-logfile - --error-logfile - \
    server_v2:app
