"""Security layer: path traversal protection, safe JSON, log redaction."""
import json
import os
import re

MAX_FILE_BYTES = 1_000_000          # 1 MB input limit
MAX_JSON_DEPTH = 20
MAX_ITEMS = 100_000
SENSITIVE_KEYS = {"password", "passwd", "secret", "token", "api_key",
                  "apikey", "authorization", "auth", "credential", "key"}

class SecurityError(Exception):
    pass

def safe_path(path, base_dir="."):
    """Resolve path and forbid escaping base_dir (blocks ../../ attacks)."""
    if not path or not isinstance(path, str):
        raise SecurityError("invalid path")
    if "\x00" in path:
        raise SecurityError("null byte in path")
    base = os.path.realpath(base_dir)
    full = os.path.realpath(os.path.join(base, path))
    if full != base and not full.startswith(base + os.sep):
        raise SecurityError(f"path escapes allowed directory: {path!r}")
    return full

def load_json_safe(path, base_dir=".", max_bytes=MAX_FILE_BYTES):
    """Size-limited JSON load. No eval/exec anywhere in this project."""
    full = safe_path(path, base_dir)
    if not os.path.isfile(full):
        raise SecurityError(f"file not found: {path!r}")
    if os.path.getsize(full) > max_bytes:
        raise SecurityError(f"file too large ({os.path.getsize(full)} bytes > {max_bytes})")

    def check_depth(obj, depth=0):
        if depth > MAX_JSON_DEPTH:
            raise SecurityError("JSON nested too deeply")
        if isinstance(obj, dict):
            for v in obj.values():
                check_depth(v, depth + 1)
        elif isinstance(obj, list):
            for v in obj:
                check_depth(v, depth + 1)

    with open(full, encoding="utf-8") as f:
        data = json.load(f)
    check_depth(data)
    return data

def redact(data):
    """Recursively mask sensitive keys before logging (passwords, tokens...)."""
    if isinstance(data, dict):
        out = {}
        for k, v in data.items():
            if str(k).lower() in SENSITIVE_KEYS:
                out[k] = "***REDACTED***"
            else:
                out[k] = redact(v)
        return out
    if isinstance(data, list):
        return [redact(v) for v in data]
    if isinstance(data, str):
        return re.sub(r"(?i)(password|token|secret)=\S+", r"\1=***", data)
    return data

def require_max_items(items, max_items=MAX_ITEMS, name="items"):
    if len(items) > max_items:
        raise SecurityError(f"{name} too large: {len(items)} > {max_items}")
    return items
