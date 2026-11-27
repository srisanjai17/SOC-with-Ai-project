# SOC Self-Protection Hardening Guide

1. **Access**: Reverse proxy (Caddy/Nginx) in front of Wazuh Dashboard; 2FA via Authentik/Keycloak. Deny :55000 and :9200 at the firewall except from SOC admin IPs.
2. **Secrets**: All keys in `.env` (chmod 600). Rotate API keys every 90 days.
3. **Integrity**: Enable auditd on the SOC host and forward its logs into Wazuh. Snapshot indexer volumes weekly (path.repo is preconfigured).
4. **Backups**: Off-site encrypted backups of Wazuh config + custom rules. Test restore quarterly.
5. **Update discipline**: Pin Wazuh versions in compose; upgrade after reading changelogs. Never auto-update a SIEM.
6. **Least privilege**: Wazuh API service account used by ai_triage.py has read-only alert access.
7. **Containment safety**: CONTAINMENT_MODE=manual until AI triage accuracy > 95% over 2 weeks of operation.
