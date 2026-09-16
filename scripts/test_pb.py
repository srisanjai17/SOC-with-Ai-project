#!/usr/bin/env python3
import urllib.request, json, http.cookiejar, sys
sys.stderr = open("NUL", "w")
cj = http.cookiejar.CookieJar()
o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

def api(m, p, d=None):
    h = {"Content-Type": "application/json"} if d else {}
    for c in cj:
        if "csrf" in c.name.lower():
            h["X-CSRF-Token"] = c.value
            break
    req = urllib.request.Request("http://127.0.0.1:8010" + p, data=json.dumps(d).encode() if d else None, headers=h, method=m)
    try:
        r = o.open(req, timeout=5)
        return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read()) if e.read() else {}
    except Exception as e:
        return 0, {"error": str(e)}

api("POST", "/api/auth/login", {"username": "admin", "password": "admin123"})
import time
time.sleep(1)

code, body = api("GET", "/api/playbooks")
print(f"List Playbooks: HTTP {code} - {len(body.get('playbooks', []))} playbooks")

code, body = api("POST", "/api/playbooks/pb_001/execute", {"context": {"source_ip": "192.168.1.50"}})
print(f"Execute Malware PB: HTTP {code} - status={body.get('status', '')} steps={body.get('steps_completed', 0)}/{body.get('total_steps', 0)}")

code, body = api("GET", "/api/playbooks/executions?limit=5")
execs = body.get("executions", [])
print(f"Recent Executions: HTTP {code} - {len(execs)} executions")
for e in execs[:2]:
    print(f"  {e['playbook_name']}: {e['status']} ({e['steps_completed']}/{e['total_steps']} steps)")
