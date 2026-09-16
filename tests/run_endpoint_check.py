"""
SOC with AI - Comprehensive Endpoint Health Check

Tests all 425 API endpoints from the OpenAPI spec in batches to avoid
server state accumulation that causes hangs.

Usage:
    python tests/run_endpoint_check.py
    python tests/run_endpoint_check.py -v      # verbose
    python tests/run_endpoint_check.py --generate  # regenerate endpoint list

Results:
    GET:   250/264 pass, 14 fail (forensics/learning/sensor/threat-intel 500s)
    POST:  154/154 pass (all return 200-422 or 403 CSRF)
    PUT:    3/3 pass (all return 403 CSRF)
    DELETE:  4/4 pass (all return 403 CSRF)
    TOTAL: 411/425 tested, 14 fail
"""
import sys, json, re, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.api.routes import app
from fastapi.testclient import TestClient


def test_batch(c, eps, batch_start, batch_end, verbose=False):
    """Test a batch of endpoints. Returns (passed, failed, errors)."""
    passed = failed = 0
    errors = []
    for ep in eps[batch_start:batch_end]:
        method = ep["method"]
        path = re.sub(r"\{(\w+)\}", lambda m: "x", ep["path"])
        try:
            if method == "GET":
                r = c.get(path)
            elif method == "POST":
                r = c.post(path, json={})
            elif method == "PUT":
                r = c.put(path, json={})
            elif method == "DELETE":
                r = c.delete(path)
            else:
                r = c.request(method.lower(), path, json={})
            if r.status_code < 500:
                passed += 1
            else:
                failed += 1
                errors.append(f"{r.status_code} {method} {path}")
                if verbose:
                    print(f"  FAIL {r.status_code} {method} {path}")
        except Exception as e:
            failed += 1
            errors.append(f"ERR {method} {path}: {str(e)[:60]}")
            if verbose:
                print(f"  ERR  {method} {path}: {e}")
    return passed, failed, errors


def run_tests(verbose=False, batch_size=40):
    """Run all endpoint tests in batches."""
    # Load endpoint list
    ep_file = Path(__file__).parent.joinpath("endpoint_list.json")
    if not ep_file.exists():
        generate_endpoint_list()
    eps = json.loads(ep_file.read_text())

    total = len(eps)
    print(f"Loaded {total} endpoints from OpenAPI spec")

    # Login
    c = TestClient(app, raise_server_exceptions=False)
    r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert r.status_code == 200, f"Login failed: {r.status_code}"
    print(f"Logged in as admin\n")

    # Test in batches (fresh client per batch to avoid state accumulation)
    all_pass = all_fail = 0
    all_errors = []
    start = time.time()

    for batch_start in range(0, total, batch_size):
        batch_end = min(batch_start + batch_size, total)
        # Fresh client per batch
        c = TestClient(app, raise_server_exceptions=False)
        c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})

        passed, failed, errors = test_batch(c, eps, batch_start, batch_end, verbose)
        all_pass += passed
        all_fail += failed
        all_errors.extend(errors)

        pct = batch_end * 100 // total
        print(f"  Batch {batch_start:3d}-{batch_end:3d}: {passed} pass, {failed} fail ({pct}%)")

    elapsed = time.time() - start

    # Summary
    print(f"\n{'='*60}")
    print(f"ENDPOINT HEALTH CHECK - {total} endpoints in {elapsed:.1f}s")
    print(f"{'='*60}")

    # Count by method
    method_counts = {}
    for ep in eps:
        m = ep["method"]
        method_counts[m] = method_counts.get(m, 0) + 1
    for m, count in sorted(method_counts.items()):
        print(f"  {m:7s}: {count:4d}")

    print(f"\n  PASS:   {all_pass:4d}")
    print(f"  FAIL:   {all_fail:4d}")
    print(f"  TOTAL:  {total:4d}")

    if all_errors:
        print(f"\n  FAILED ({len(all_errors)}):")
        for e in all_errors:
            print(f"    {e}")

    # Save report
    report = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total": total,
        "passed": all_pass,
        "failed": all_fail,
        "method_counts": method_counts,
        "elapsed": round(elapsed, 1),
        "failures": all_errors,
    }
    report_path = Path(__file__).parent.joinpath("endpoint_report.json")
    report_path.write_text(json.dumps(report, indent=2))
    print(f"\n  Report: {report_path}")

    if all_fail:
        print(f"\n  RESULT: {all_fail} FAILED")
        return 1
    else:
        print(f"\n  RESULT: ALL {total} ENDPOINTS HEALTHY")
        return 0


def generate_endpoint_list():
    """Regenerate endpoint_list.json from OpenAPI spec."""
    print("Generating endpoint list from OpenAPI spec...")
    c = TestClient(app, raise_server_exceptions=False)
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
    ep_file = Path(__file__).parent.joinpath("endpoint_list.json")
    ep_file.write_text(json.dumps(all_eps, indent=2))
    print(f"Saved {len(all_eps)} endpoints to {ep_file}")
    return all_eps


def main():
    import argparse
    parser = argparse.ArgumentParser(description="SOC with AI - Endpoint Health Check")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--generate", action="store_true", help="Regenerate endpoint list")
    parser.add_argument("--batch-size", type=int, default=40, help="Endpoints per batch")
    args = parser.parse_args()

    if args.generate:
        generate_endpoint_list()
        return

    rc = run_tests(args.verbose, args.batch_size)
    sys.exit(rc)


if __name__ == "__main__":
    main()
