"""Launch the SOC with AI server (single entrypoint).

    python server.py                 → http://localhost:8000
    python server.py --port 9000
    python server.py --reload        → development auto-reload

Reads configuration from .env in this directory (if python-dotenv is
installed) before importing the app, so SOC_* settings apply at startup.
Docker uses this same entrypoint (server.py --host 0.0.0.0 --port 8000).
"""

import argparse
from pathlib import Path

import uvicorn

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).with_name(".env"))
except ImportError:
    # python-dotenv is optional; exported environment variables still work.
    pass


def main():
    parser = argparse.ArgumentParser(description="SOC with AI")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host")
    parser.add_argument("--port", type=int, default=8000, help="Bind port")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload")
    args = parser.parse_args()

    print("\n  SOC with AI")
    print(f"   Dashboard: http://127.0.0.1:{args.port}/")
    print(f"   Health:    http://127.0.0.1:{args.port}/api/health\n")

    uvicorn.run(
        "src.api.routes:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )


if __name__ == "__main__":
    main()
