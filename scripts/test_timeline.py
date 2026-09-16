import urllib.request
import json
import sys
import time

# sys.stderr = open('NUL', 'w')  # Uncomment to hide errors

# Login
req = urllib.request.Request(
    'http://127.0.0.1:8002/api/auth/login',
    data=json.dumps({'username': 'admin', 'password': 'admin123'}).encode(),
    headers={'Content-Type': 'application/json'}
)
resp = urllib.request.urlopen(req)
cookie = resp.headers.get('Set-Cookie', '').split(';')[0]

# Get CSRF token from cookie
import http.cookiejar
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
# Re-login to capture all cookies
req_login = urllib.request.Request(
    'http://127.0.0.1:8002/api/auth/login',
    data=json.dumps({'username': 'admin', 'password': 'admin123'}).encode(),
    headers={'Content-Type': 'application/json'}
)
resp_login = opener.open(req_login)
login_data = json.loads(resp_login.read())
cookie = resp_login.headers.get('Set-Cookie', '').split(';')[0]

# Get CSRF token from cookies
csrf_token = ''
for c in cj:
    if c.name == 'csrf_token':
        csrf_token = c.value
        break
print(f'CSRF token: {csrf_token[:20]}...')

# Create test incidents
for i in range(3):
    req2 = urllib.request.Request(
        'http://127.0.0.1:8002/api/power/incidents/create',
        data=json.dumps({
            'title': f'Test Incident {i+1}',
            'severity': 'P1_critical',
            'source_ip': f'10.0.0.{i+10}',
            'destination_ip': '192.168.0.50',
            'description': 'Test incident for timeline'
        }).encode(),
        headers={'Content-Type': 'application/json', 'Cookie': cookie, 'X-CSRF-Token': csrf_token}
    )
    resp2 = opener.open(req2)
    data = json.loads(resp2.read())
    print(f'Created: {data.get("incident_id", "?")}')

time.sleep(1)

# Check timeline
req3 = urllib.request.Request(
    'http://127.0.0.1:8002/api/incidents/timeline?limit=5',
    headers={'Cookie': cookie}
)
resp3 = opener.open(req3)
tl = json.loads(resp3.read())
print(f'Timeline: {tl["count"]} incidents')
for t in tl.get('timeline', []):
    inc = t.get('incident', {})
    print(f'  {inc.get("severity")} | {inc.get("status")} | {inc.get("title")}')
    print(f'    steps={t.get("total_steps")} done={t.get("completed_steps")} running={t.get("running_steps")}')
    print(f'    SLA: {inc.get("time_remaining_minutes")}m, breached={inc.get("sla_breached")}')
    print(f'    progress={t.get("progress_pct")}% avg_duration={t.get("avg_step_duration")}s')
