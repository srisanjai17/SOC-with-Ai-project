"""Secure step-by-step inspector: python tools/debug_cli.py input.json [--max-items N]"""
import argparse, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.logging_config import setup_logging
from src.security import load_json_safe, require_max_items, redact
from src.core import normalize

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input_file")
    ap.add_argument("--max-items", type=int, default=100_000)
    args = ap.parse_args()

    log = setup_logging(level=10)
    payload = load_json_safe(args.input_file)
    data = payload["data"]
    require_max_items(data, args.max_items)
    log.debug("raw input (redacted): %s", redact(data))
    lo, hi = min(data), max(data)
    log.debug("min=%s max=%s span=%s", lo, hi, hi - lo)
    out = normalize(data)
    log.debug("normalized output: %s", out)
    for i, (a, b) in enumerate(zip(data, out)):
        print(f"  [{i}] {a:>8} -> {b:.4f}")

if __name__ == "__main__":
    from src.security import SecurityError
    try:
        main()
    except (SecurityError, KeyError, ValueError) as e:
        print(f"ERROR: {e}")
        sys.exit(1)
