#!/usr/bin/env bash
# BlueDefense-AI — one-shot lab setup (Ubuntu/Debian). Run as a user with docker perms.
set -euo pipefail
echo "[*] Checking prerequisites..."
command -v docker >/dev/null || { echo "Install Docker first: https://docs.docker.com/get-docker/"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Install docker compose plugin"; exit 1; }
MEM=$(free -g | awk '/^Mem:/{print $2}'); [ "$MEM" -ge 15 ] || echo "[!] Warning: <16GB RAM detected"

echo "[*] Writing env file..."
cp configs/.env.example .env 2>/dev/null || true
[ -f .env ] && [ ! -s .env ] && cp configs/.env.example .env
chmod 600 .env
echo "  -> Edit .env and add your API keys + set a strong WAZUH_API_PASS"

echo "[*] Starting SIEM stack..."
docker compose up -d
echo "[*] Waiting for the dashboard (this takes 1-3 min)..."
until curl -ks https://localhost >/dev/null; do sleep 10; done
echo "[+] Stack up. Dashboard: https://localhost (see docker-compose.yml for credentials)"

echo "[*] Installing Python AI layer..."
pip3 install -q requests rich python-dotenv pyod pandas scikit-learn joblib
echo "[*] (Optional) Ollama for AI triage: curl -fsSL https://ollama.com/install.sh | sh && ollama pull llama3.1:8b"

echo "[+] Done. Next: enroll agents, then 'python ai/ai_triage.py --daemon'"
