"""Secure benchmark: python tools/benchmark.py truth.json [--max-items N]"""
import argparse, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.metrics import accuracy, precision_recall_f1, mae, rmse
from src.security import load_json_safe, require_max_items, redact
from src.logging_config import setup_logging

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("truth_file")
    ap.add_argument("--max-items", type=int, default=100_000)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    log = setup_logging(level=10 if args.verbose else 20)
    d = load_json_safe(args.truth_file)
    pred, true = d["pred"], d["true"]
    require_max_items(pred, args.max_items, "pred")
    require_max_items(true, args.max_items, "true")
    log.info("benchmark input: %s", redact(d))
    print(f"Accuracy : {accuracy(pred, true):.3f}")
    print(f"MAE      : {mae(pred, true):.4f}")
    print(f"RMSE     : {rmse(pred, true):.4f}")
    print(f"P/R/F1   : {precision_recall_f1(pred, true)}")

if __name__ == "__main__":
    from src.security import SecurityError
    from src.logging_config import setup_logging
    try:
        main()
    except (SecurityError, KeyError, ValueError) as e:
        setup_logging().error("FAILED: %s: %s", type(e).__name__, e)
        sys.exit(1)
