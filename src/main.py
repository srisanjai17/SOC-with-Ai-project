"""Secure CLI: all options functional.
  --input FILE      JSON input (path-traversal protected, size-limited)
  --output FILE     save result (also path-protected)
  --log-file FILE   write logs to file as well as console
  --verbose         DEBUG logging
  --max-items N     reject inputs larger than N (default 100000)
"""
import argparse, json, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.core import process
from src.validation import ValidationError
from src.security import SecurityError, safe_path, load_json_safe, require_max_items, redact
from src.logging_config import setup_logging

def main():
    ap = argparse.ArgumentParser(description="Secure project template CLI")
    ap.add_argument("--input", required=True)
    ap.add_argument("--output")
    ap.add_argument("--log-file")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--max-items", type=int, default=100_000)
    args = ap.parse_args()

    log = setup_logging(level=10 if args.verbose else 20, log_file=args.log_file)
    try:
        payload = load_json_safe(args.input)
        data = payload["data"]
        require_max_items(data, args.max_items)
        log.info("input loaded: %s", redact(payload))
        result = process(data)
        print(json.dumps(result, indent=2))
        if args.output:
            out_path = safe_path(args.output)
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            log.info("saved -> %s", out_path)
    except (ValidationError, SecurityError, KeyError, json.JSONDecodeError) as e:
        log.error("FAILED: %s", type(e).__name__)
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
