import urllib.request, http.cookiejar, json, sys

try:
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.open(urllib.request.Request(
        'http://127.0.0.1:8002/api/auth/login',
        data=json.dumps({'username': 'admin', 'password': 'admin123'}).encode(),
        headers={'Content-Type': 'application/json'}
    ))
    # Get CSRF token from cookie
    csrf = ''
    for c in cj:
        if c.name == 'csrf_token':
            csrf = c.value
            break
    print(f"CSRF token: {csrf[:20]}...")
    # Start watchdog with CSRF
    r2 = opener.open(urllib.request.Request(
        'http://127.0.0.1:8002/api/watchdog/start?mode=demo',
        method='POST',
        headers={'X-CSRF-Token': csrf, 'Content-Type': 'application/json'}
    ))
    d = json.loads(r2.read())
    print(f"Watchdog: {d.get('status', 'unknown')} mode={d.get('mode', 'unknown')}")
    # Check status
    r3 = opener.open(urllib.request.Request('http://127.0.0.1:8002/api/watchdog/stats'))
    stats = json.loads(r3.read())
    print(f"Stats: running={stats.get('running', 'unknown')} devices={stats.get('devices_count', 0)}")
except Exception as e:
    print(f"Error: {e}")
