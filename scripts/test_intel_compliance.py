#!/usr/bin/env python3
"""Test Threat Intelligence & Compliance endpoints."""
import urllib.request, json, http.cookiejar, sys
sys.stderr = open("NUL", "w")

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
BASE = "http://127.0.0.1:8010"


_csrf = None

def api(method, path, data=None):
    global _csrf
    h = {"Content-Type": "application/json"} if data else {}
    if _csrf:
        h["X-CSRF-Token"] = _csrf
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


# Login and get CSRF
api("POST", "/api/auth/login", {"username": "admin", "password": "admin123"})
for c in cj:
    if "csrf" in c.name.lower():
        _csrf = c.value

tests = [
    ("GET", "/api/threat-intel/stats", None, "TI Stats"),
    ("GET", "/api/threat-intel/iocs?limit=3", None, "List IOCs"),
    ("POST", "/api/threat-intel/lookup", {"ioc": "91.215.85.142", "ioc_type": "ip"}, "Lookup IP"),
    ("GET", "/api/threat-intel/enrich-ip/185.220.101.1", None, "Enrich IP"),
    ("GET", "/api/threat-intel/actors", None, "Threat Actors"),
    ("GET", "/api/threat-intel/feeds", None, "TI Feeds"),
    ("GET", "/api/compliance/stats", None, "Compliance Stats"),
    ("GET", "/api/compliance/summary", None, "Compliance Summary"),
    ("GET", "/api/compliance/controls?framework=gdpr", None, "GDPR Controls"),
    ("GET", "/api/compliance/report/soc2", None, "SOC2 Report"),
    ("GET", "/api/compliance/frameworks", None, "Frameworks"),
    ("POST", "/api/threat-intel/iocs", {"value": "192.168.1.100", "ioc_type": "ip", "confidence": 0.5, "threat_type": "test"}, "Add IOC"),
]

passed = 0
for method, path, data, name in tests:
    code, body = api(method, path, data)
    status = "PASS" if code == 200 else "FAIL"
    if status == "PASS":
        passed += 1
    
    extra = ""
    if name == "TI Stats":
        extra = f" iocs={body.get('total_iocs',0)} feeds={body.get('feeds_active',0)} actors={body.get('threat_actors',0)}"
    elif name == "Lookup IP":
        extra = f" found={body.get('found',False)}"
    elif name == "Enrich IP":
        extra = f" threat={body.get('threat_level','?')} rep={body.get('reputation_score',0)}"
    elif name == "Compliance Stats":
        extra = f" score={body.get('overall_score',0)}%"
    elif name == "Compliance Summary":
        for fw, s in body.items():
            extra += f" {fw}={s['score']}%"
    elif name == "SOC2 Report":
        extra = f" score={body.get('score',0)}%"
    elif name == "Add IOC":
        extra = f" status={body.get('status','')}"
    
    print(f"  [{status}] {name:25s} HTTP {code}{extra}")

print(f"\n  RESULT: {passed}/{len(tests)} endpoints verified")
print("=" * 60)
