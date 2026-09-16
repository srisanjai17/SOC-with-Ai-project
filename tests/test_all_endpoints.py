"""
SOC with AI — Comprehensive Endpoint Health Check

Tests all 425+ API endpoints from the OpenAPI spec with authenticated session.
Uses FastAPI TestClient for proper cookie/session handling.

Usage:
    python tests/test_all_endpoints.py
    python tests/test_all_endpoints.py -v          # verbose
    python tests/test_all_endpoints.py --generate   # regenerate endpoint list
"""

import json
import sys
import time
import argparse
from collections import defaultdict
from pathlib import Path

# ── Path setup ─────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# ── Configuration ──────────────────────────────────────────────────────────
USERNAME = "admin"
PASSWORD = "admin123"
ENDPOINT_LIST = Path(__file__).parent / "endpoint_list.json"
REPORT_FILE = Path(__file__).parent / "endpoint_report.json"

# Path parameters: map {param_name} -> dummy value
PATH_PARAM_MAP = {
    "{name}": "test", "{incident_id}": "INC-001", "{alert_id}": "ALT-001",
    "{ip}": "10.0.0.1", "{device_ip}": "10.0.0.1", "{host}": "WS-PROD-01",
    "{rule_id}": "rule-001", "{playbook_id}": "pb-001", "{workflow_id}": "wf-001",
    "{id}": "1", "{model_name}": "isolation_forest", "{schedule_id}": "sch-001",
    "{version}": "1", "{actor_id}": "actor-001", "{feed_id}": "feed-001",
    "{execution_id}": "exec-001", "{rule_name}": "rule-default",
}

# POST endpoints that need a JSON body
POST_BODY_MAP = {
    "/api/auth/login": {"username": USERNAME, "password": PASSWORD},
    "/api/auth/logout": {},
    "/api/watchdog/start": {}, "/api/watchdog/stop": {},
    "/api/network/start": {}, "/api/network/stop": {},
    "/api/capture/start": {}, "/api/capture/stop": {},
    "/api/capture/rate-limit": {"max_requests": 100, "window_seconds": 60},
    "/api/ai/train": {}, "/api/ai/retrain": {},
    "/api/feedback": {"alert_id": "test", "label": "true_positive"},
    "/api/incidents/create": {"title": "Test incident", "severity": "low"},
    "/api/chat": {"message": "What is the system status?"},
    "/api/reports/generate": {"type": "executive"},
    "/api/webhooks": {"url": "https://example.com/hook", "events": ["alert"]},
    "/api/search": {"query": "test"},
    "/api/training/start": {},
    "/api/learning/trigger": {},
    "/api/compliance/verify": {},
    "/api/onboarding/test-capture": {},
    "/api/capture/test": {},
    "/api/defense/block-ip": {"ip": "192.0.2.1"},
    "/api/defense/unblock-ip": {"ip": "192.0.2.1"},
    "/api/isolate/block": {"ip": "192.0.2.1"},
    "/api/isolate/unblock": {"ip": "192.0.2.1"},
    "/api/auto-isolation/block": {"ip": "192.0.2.1", "reason": "test"},
    "/api/forensics/investigate": {"target": "10.0.0.1"},
    "/api/firewall/add-rule": {"ip": "192.0.2.1", "action": "block"},
    "/api/firewall/remove-rule": {"ip": "192.0.2.1"},
    "/api/threat-intel/add-ioc": {"indicator": "192.0.2.1", "type": "ip"},
    "/api/phishing/report": {"url": "https://example.com/phish"},
    "/api/filescan/scan": {"filename": "test.txt"},
    "/api/heatmap/generate-demo": {},
    "/api/network/demo": {},
    "/api/notifications/read-all": {},
    "/api/automation/trigger": {"action": "test"},
    "/api/trust/feedback": {"alert_id": "test", "trust_delta": 0},
    "/api/model-monitor/feedback": {"model": "ensemble", "correct": True},
    "/api/learning/feedback": {"model": "ensemble", "correct": True},
    "/api/drift/acknowledge": {"alert_id": "drift-001"},
    "/api/killchain/link": {"incident_id": "INC-001", "stage": "reconnaissance"},
}

# Endpoints to skip (destructive, need special setup, or trigger restarts)
SKIP_PATTERNS = [
    "/api/admin/elevate", "/api/admin/restart",
    "/api/db/migrate", "/api/db/backup",
    "/api/integrations/test", "/api/webhooks/test",
    "/api/soc-reports/delete",
]


def resolve_path(path):
    """Replace {param} with dummy values."""
    import re
    return re.sub(r"\{(\w+)\}", lambda m: PATH_PARAM_MAP.get(m.group(1), "x"), path)


def is_skipped(path):
    """Check if endpoint should be skipped."""
    return any(path.startswith(s) for s in SKIP_PATTERNS)


def generate_endpoint_list():
    """Regenerate endpoint_list.json from OpenAPI spec."""
    print("Generating endpoint list from OpenAPI spec...")
    from src.api.routes import app
    from fastapi.testclient import TestClient
    c = TestClient(app)
    spec = c.get("/openapi.json").json()
    paths = spec.get("paths", {})
    all_eps = []
    for path, methods in sorted(paths.items()):
        for method, info in methods.items():
            if method not in ("get", "post", "put", "patch", "delete"):
                continue
            params = info.get("parameters", [])
            path_params = [p["name"] for p in params if p.get("in") == "path"]
            all_eps.append({
                "method": method.upper(),
                "path": path,
                "has_path_params": bool(path_params),
                "summary": info.get("summary", ""),
            })
    ENDPOINT_LIST.write_text(json.dumps(all_eps, indent=2))
    print(f"Saved {len(all_eps)} endpoints to {ENDPOINT_LIST}")
    return all_eps


def run_tests(verbose=False):
    """Run all endpoint tests using FastAPI TestClient."""
    # Load endpoint list
    if not ENDPOINT_LIST.exists():
        generate_endpoint_list()
    endpoints = json.loads(ENDPOINT_LIST.read_text())

    # Import app and create test client
    from src.api.routes import app
    from fastapi.testclient import TestClient
    client = TestClient(app, raise_server_exceptions=False)

    # Login
    print(f"Logging in as {USERNAME}...")
    r = client.post("/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    if r.status_code != 200 or r.json().get("status") != "ok":
        print(f"ERROR: Login failed: {r.status_code} {r.text[:200]}")
        sys.exit(1)
    print("Login successful.\n")

    # Test all endpoints
    results = {"pass": [], "fail": [], "skip": []}
    status_counts = defaultdict(int)
    start = time.time()

    total = len(endpoints)
    print(f"Testing {total} endpoints...\n")

    for i, ep in enumerate(endpoints):
        method = ep["method"]
        path = ep["path"]
        test_path = resolve_path(path) if ep["has_path_params"] else path

        if is_skipped(test_path):
            results["skip"].append((method, path, "skipped"))
            status_counts["skip"] += 1
            continue

        # Build request
        body = None
        if method == "POST":
            body = POST_BODY_MAP.get(test_path, {})

        try:
            if method == "GET":
                r = client.get(test_path)
            elif method == "POST":
                r = client.post(test_path, json=body)
            elif method == "PUT":
                r = client.put(test_path, json=body or {})
            elif method == "PATCH":
                r = client.patch(test_path, json=body or {})
            elif method == "DELETE":
                r = client.delete(test_path)
            else:
                r = client.request(method, test_path)
            status = r.status_code
        except Exception as e:
            status = 0
            results["fail"].append((method, path, f"EXCEPTION: {e}"))
            status_counts[0] += 1
            if verbose:
                print(f"  \033[91mEXC \033[0m {method:6s} {test_path}  -> {e}")
            continue

        status_counts[status] += 1

        if status in (200, 201, 204, 422):
            results["pass"].append((method, path, status))
            label = "PASS"
            color = "\033[92m"
        elif status in (401, 403, 404, 405):
            results["skip"].append((method, path, f"{status}"))
            label = "SKIP"
            color = "\033[93m"
        elif status >= 500:
            results["fail"].append((method, path, f"{status}"))
            label = "FAIL"
            color = "\033[91m"
        else:
            results["pass"].append((method, path, status))
            label = "PASS"
            color = "\033[92m"

        if verbose or label == "FAIL":
            print(f"  {color}{label}\033[0m {method:6s} {test_path}  -> {status}")

        # Progress
        if (i + 1) % 100 == 0:
            print(f"  ... {i + 1}/{total} tested ...")

    elapsed = time.time() - start

    # Summary
    print("\n" + "=" * 80)
    print(f"  RESULTS - {total} endpoints tested in {elapsed:.1f}s")
    print("=" * 80)
    print(f"  PASS:  {len(results['pass']):4d}  (200/201/204/422)")
    print(f"  SKIP:  {len(results['skip']):4d}  (401/403/404/405/special)")
    print(f"  FAIL:  {len(results['fail']):4d}  (5xx server errors)")
    print(f"  TOTAL: {total:4d}")
    print()

    # Status code distribution
    print("  Status Code Distribution:")
    for code in sorted(status_counts.keys()):
        if code > 0:
            names = {200: "OK", 201: "Created", 204: "No Content", 401: "Unauthorized",
                     403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
                     422: "Validation Error"}
            name = names.get(code, f"HTTP {code}")
            print(f"    {code:3d} {name}: {status_counts[code]}")
    print()

    # Failures
    if results["fail"]:
        print("  FAILED ENDPOINTS:")
        for method, path, info in results["fail"]:
            print(f"    {method:6s} {path}  -> {info}")
        print()

    # Save report
    report = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total": total,
        "passed": len(results["pass"]),
        "skipped": len(results["skip"]),
        "failed": len(results["fail"]),
        "elapsed_seconds": round(elapsed, 1),
        "status_distribution": dict(status_counts),
        "failures": [{"method": m, "path": p, "info": i} for m, p, i in results["fail"]],
    }
    REPORT_FILE.write_text(json.dumps(report, indent=2))
    print(f"  Report saved to: {REPORT_FILE}")

    if results["fail"]:
        print(f"\n  \033[91mRESULT: {len(results['fail'])} FAILED\033[0m")
        return 1
    else:
        print(f"\n  \033[92mRESULT: ALL ENDPOINTS HEALTHY\033[0m")
        return 0


def main():
    parser = argparse.ArgumentParser(description="SOC with AI - Comprehensive Endpoint Health Check")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show all results")
    parser.add_argument("--generate", action="store_true", help="Regenerate endpoint list")
    args = parser.parse_args()

    if args.generate:
        generate_endpoint_list()
        return

    rc = run_tests(args.verbose)
    sys.exit(rc)


if __name__ == "__main__":
    main()
