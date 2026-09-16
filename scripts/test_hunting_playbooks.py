#!/usr/bin/env python3
"""Test Threat Hunting & Playbook endpoints."""
import urllib.request, json, http.cookiejar, sys
sys.stderr = open("NUL", "w")

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
BASE = "http://127.0.0.1:8010"


def api(method, path, data=None):
    h = {"Content-Type": "application/json"} if data else {}
    for c in cj:
        if "csrf" in c.name.lower():
            h["X-CSRF-Token"] = c.value
            break
    req = urllib.request.Request(BASE + path, data=json.dumps(data).encode() if data else None, headers=h, method=method)
    try:
        r = opener.open(req, timeout=5)
        body = r.read()
        return r.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        body = e.read()
        return e.code, json.loads(body) if body else {}
    except Exception as e:
        return 0, {"error": str(e)}


api("POST", "/api/auth/login", {"username": "admin", "password": "admin123"})

tests = [
    # Hunting
    ("GET", "/api/hunt/stats", None, "Hunt Stats"),
    ("GET", "/api/hunt/queries", None, "List Queries"),
    ("POST", "/api/hunt/seed", None, "Seed Events"),
    ("POST", "/api/hunt/execute/hunt_001", None, "Execute Lateral Movement Hunt"),
    ("POST", "/api/hunt/execute/hunt_002", None, "Execute C2 Beacon Hunt"),
    ("POST", "/api/hunt/execute/hunt_003", None, "Execute Exfil Hunt"),
    ("GET", "/api/hunt/results?limit=5", None, "Recent Results"),
    # Playbooks
    ("GET", "/api/playbooks", None, "List Playbooks"),
    ("GET", "/api/playbooks/stats", None, "Playbook Stats"),
    ("POST", "/api/playbooks/pb_001/execute", {"context": {"source_ip": "192.168.1.50"}}, "Execute Malware Playbook"),
    ("POST", "/api/playbooks/pb_004/execute", {"context": {"source_ip": "10.0.1.100"}}, "Execute Phishing Playbook"),
    ("GET", "/api/playbooks/executions?limit=5", None, "Recent Executions"),
]

passed = 0
for method, path, data, name in tests:
    code, body = api(method, path, data)
    status = "PASS" if code == 200 else "FAIL"
    if status == "PASS":
        passed += 1

    extra = ""
    if name == "Hunt Stats":
        extra = f" events={body.get('stored_events',0)} queries={body.get('saved_queries',0)}"
    elif name == "List Queries":
        extra = f" {len(body.get('queries',[]))} queries"
    elif name == "Seed Events":
        extra = f" added={body.get('events_added',0)}"
    elif "Execute" in name and "Hunt" in name:
        extra = f" matched={body.get('events_matched',0)}/{body.get('events_total',0)} time={body.get('execution_time_ms',0):.1f}ms"
    elif name == "List Playbooks":
        extra = f" {len(body.get('playbooks',[]))} playbooks"
    elif name == "Playbook Stats":
        extra = f" executions={body.get('total_executions',0)}"
    elif "Execute" in name and "Playbook" in name:
        extra = f" status={body.get('status','')} steps={body.get('steps_completed',0)}/{body.get('total_steps',0)}"
    elif name == "Recent Executions":
        execs = body.get("executions", [])
        extra = f" {len(execs)} executions"

    print(f"  [{status}] {name:35s} HTTP {code}{extra}")

print(f"\n  RESULT: {passed}/{len(tests)} endpoints verified")
print("=" * 60)
