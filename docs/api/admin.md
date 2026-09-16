# Admin & Elevation

> Privileged actions, elevation and administrative audit.

**12 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/admin/check` | Check if running with admin privileges for packet capture |
| POST | `/api/admin/elevate` | Request UAC elevation for live capture |
| POST | `/api/admin/install-npcap` | Download Npcap installer for Windows |
| GET | `/api/compliance/export` | Export audit evidence |
| GET | `/api/compliance/query` | Query audit log entries |
| GET | `/api/compliance/status` | Get compliance framework status |
| GET | `/api/compliance/verify` | Verify audit chain integrity |
| GET | `/api/security/dashboard` | Security overview dashboard |
| GET | `/api/security/events` | Get security events |
| GET | `/api/security/ip-blacklist` | Get IP blacklist stats |
| POST | `/api/security/ip-blacklist` | Blacklist an IP |
| DELETE | `/api/security/ip-blacklist/{ip_address}` | Remove IP from blacklist |
