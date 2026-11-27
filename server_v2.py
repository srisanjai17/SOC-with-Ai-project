"""SOC with AI — Hardened launcher (Aegis pack).

Replaces `python server.py` — applies the full security layer and mounts
the Power Engine v2 before serving:

    python server_v2.py                 # dev
    gunicorn -k uvicorn.workers.UvicornWorker -w 4 -b 0.0.0.0:8000 server_v2:app
"""

from __future__ import annotations

import argparse

from src.api.routes import app as _app
from soc_security_enhancer import harden
from soc_powerup import attach_power

app = harden(_app)
attach_power(app)


def main():
    parser = argparse.ArgumentParser(description="SOC with AI (Aegis hardened)")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    import uvicorn
    print()
    print("  SOC with AI - Aegis hardened")
    print(f"   Dashboard: http://{args.host}:{args.port}/")
    print(f"   Power API: http://{args.host}:{args.port}/api/v2/engines")
    print(f"   API docs:  http://{args.host}:{args.port}/docs")
    print()
    uvicorn.run("server_v2:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
