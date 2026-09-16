import urllib.request, http.cookiejar, json, sys

try:
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.open(urllib.request.Request(
        'http://127.0.0.1:8002/api/auth/login',
        data=json.dumps({'username': 'admin', 'password': 'admin123'}).encode(),
        headers={'Content-Type': 'application/json'}
    ))
    csrf = ''
    for c in cj:
        if c.name == 'csrf_token':
            csrf = c.value
            break

    # Generate demo attacks
    r = opener.open(urllib.request.Request(
        'http://127.0.0.1:8002/api/heatmap/generate-demo?count=30',
        method='POST',
        headers={'X-CSRF-Token': csrf, 'Content-Type': 'application/json'}
    ))
    d = json.loads(r.read())
    print(f"Generated: {d.get('generated', 0)} attacks")

    # Get attacks
    r2 = opener.open(urllib.request.Request('http://127.0.0.1:8002/api/heatmap/attacks?limit=5'))
    attacks = json.loads(r2.read())
    print(f"Attacks: {len(attacks.get('attacks', []))} shown")
    for a in attacks.get('attacks', [])[:3]:
        print(f"  {a.get('src_country', '?')} -> {a.get('dst_country', '?')} [{a.get('severity', '?')}]")

    # Get summary
    r4 = opener.open(urllib.request.Request('http://127.0.0.1:8002/api/heatmap/summary'))
    summary = json.loads(r4.read())
    print(f"Summary: {summary.get('total_attacks', 0)} attacks, {summary.get('countries_involved', 0)} countries")
except Exception as e:
    print(f"Error: {e}")
