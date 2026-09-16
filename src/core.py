"""YOUR CORE LOGIC. Replace process() with what your project really does.

Example: normalize a list of numbers to [0, 1] and report stats.
"""
from src.validation import require_list_of_numbers
from src.logging_config import setup_logging

log = setup_logging()

def normalize(values):
    """Scale numbers to [0,1]. Handles equal-values edge case."""
    vals = require_list_of_numbers(values, "values")
    lo, hi = min(vals), max(vals)
    if hi == lo:
        log.warning("All values equal (%s); returning 0.5 for each", lo)
        return [0.5 for _ in vals]
    out = [(v - lo) / (hi - lo) for v in vals]
    log.info("normalized %d values (min=%.3f max=%.3f)", len(out), lo, hi)
    return out

def process(data):
    """Main pipeline step: validate -> compute -> return result dict."""
    log.info("process() started with %d items", len(data))
    result = normalize(data)
    log.info("process() finished")
    return {"normalized": result, "count": len(result)}
