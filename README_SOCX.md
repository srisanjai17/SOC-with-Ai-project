# SOC-X Advanced Pack v1.0

Drop-in upgrade for SOC with AI. Adds next-generation detection, hunting,
active tools, IOC extraction and case management. Requires the Aegis files
(`soc_security_enhancer.py`, `soc_powerup.py`) already in your project.

## Install

    cp socx_engines.py socx_hunting.py socx_tools.py server_v3.py <project>/
    python server_v3.py            # or: gunicorn -k uvicorn.workers.UvicornWorker server_v3:app

## New API surface (all under /api/x, session/bearer required)

| Endpoint | What it does |
|---|---|
| POST /api/x/detect/event | Feed one event; runs all 8 advanced engines |
| POST /api/x/detect/events | Bulk ingest (feeds hunting buffer too) |
| GET  /api/x/detect/stats | Engine statistics |
| POST /api/x/hunts/run | Execute all 6 built-in hunts |
| GET  /api/x/hunts/stats | Hunt statistics + library |
| POST /api/x/iocs/extract | Pull IPs/hashes/URLs/domains/CVEs/paths from any text |
| POST /api/x/scan | Async port scan + banner grab + exposure score |
| POST /api/x/ssl/analyze | TLS cert/cipher/grade analysis |
| POST /api/x/logs/parse | Parse syslog / auth / HTTP access / NDJSON |
| POST /api/x/cases | Open incident case |
| GET/POST /api/x/cases/{id}[...] | Evidence (SHA-256 chained), tasks, close, report |

## Detection engines

dns_tunnel, ja3_anomaly, kerberoasting, proc_injection, entropy_payload,
fast_flux, webshell, lateral_movement — all MITRE-mapped, all verified
against live attack simulations.

## Verification

1. `python server_v3.py` -> boot banner shows both Power and SOC-X URLs
2. POST /api/x/iocs/extract with a paste -> structured IOCs
3. POST /api/x/scan {"target":"127.0.0.1"} -> open ports + exposure score
4. Feed 25 long TXT DNS queries -> /api/x/detect/stats shows dns_tunnel
